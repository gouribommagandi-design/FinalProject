"""Fine-tune DistilBERT (or any BERT-style model) as the neural part of the firewall.

    python train_bert.py                      # DistilBERT, needs internet once to download the pretrained weights
    python train_bert.py --epochs 4 --batch 16
    python train_bert.py --tiny               # pipeline self-test: tiny BERT trained from scratch, NO download, NOT a real result

What it does
  1. Uses the SAME group split, normalisation and augmentation as train_model.py (no leakage).
  2. Fine-tunes with class weights, warm-up + linear decay, keeps the epoch with the best validation loss.
  3. Picks the TF-IDF/BERT blend weight and the review/block thresholds on VALIDATION data only.
  4. Reports TF-IDF-only vs BERT-only vs blend on the test set and the hand-written blind sets.
  5. Saves models/bert_classifier/ (+ blend.json). The app and firewall load it automatically on the next start.
Takes roughly 10-25 minutes on a normal laptop CPU (a few minutes with a GPU).
"""
import argparse
import copy
import json
import os
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
DEFAULT_OUT = ROOT / "models" / "bert_classifier"


def parse(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="distilbert/distilbert-base-uncased")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--max-len", type=int, default=96)
    ap.add_argument("--lr", type=float, default=None, help="default 3e-5 (pretrained) or 2e-3 (--tiny)")
    ap.add_argument("--tiny", action="store_true", help="offline self-test with a tiny randomly initialised BERT")
    ap.add_argument("--limit", type=int, default=0, help="use only N training rows (smoke test)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--results", default=str(ROOT / "results" / "bert_results.json"))
    ap.add_argument("--seed", type=int, default=42)
    return ap.parse_args(argv)


def build_tiny(texts, out_dir):
    """Train a small WordPiece vocab locally and create a 2-layer BERT. Only for testing the pipeline offline."""
    from tokenizers import BertWordPieceTokenizer
    from transformers import BertConfig, BertForSequenceClassification, BertTokenizerFast
    out_dir.mkdir(parents=True, exist_ok=True)
    wp = BertWordPieceTokenizer(lowercase=True)
    wp.train_from_iterator(texts, vocab_size=3000, min_frequency=2, limit_alphabet=200,
                           special_tokens=["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"])
    wp.save_model(str(out_dir))
    tok = BertTokenizerFast(vocab_file=str(out_dir / "vocab.txt"), do_lower_case=True)
    cfg = BertConfig(vocab_size=tok.vocab_size, hidden_size=96, num_hidden_layers=2, num_attention_heads=4,
                     intermediate_size=192, max_position_embeddings=256, num_labels=2)
    return tok, BertForSequenceClassification(cfg)


def predict_probs(model, tok, texts, max_len, device, batch=32):
    import torch
    model.eval()
    out = []
    for i in range(0, len(texts), batch):
        enc = tok(list(texts[i:i + batch]), return_tensors="pt", truncation=True, max_length=max_len, padding=True).to(device)
        with torch.no_grad():
            out.extend(torch.softmax(model(**enc).logits, dim=-1)[:, 1].cpu().tolist())
    return np.array(out)


def main(argv=None):
    args = parse(argv)
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup
    except ImportError:
        sys.exit("Missing packages. Run:  python -m pip install torch transformers tokenizers")
    from sklearn.metrics import average_precision_score

    from augment import augment
    from train_model import prep, tune_thresholds

    random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    torch.set_num_threads(max(1, os.cpu_count() or 1))
    out_dir = Path(args.out)

    df = pd.read_csv(ROOT / "data" / "dataset_v2.csv").dropna(subset=["text", "label"])
    tr, va, te = (df[df.split == s] for s in ("train", "val", "test"))
    if args.limit:
        tr = tr.sample(min(args.limit, len(tr)), random_state=args.seed)
    tr_aug = augment(tr, frac=0.7, copies=1)
    Xtr, ytr = prep(tr_aug.text), tr_aug.label.astype(int).values
    Xva, yva = prep(va.text), va.label.astype(int).values
    print(f"device={device}  train={len(Xtr)} (incl. augmented)  val={len(Xva)}  test={len(te)}")

    if args.tiny:
        print("TINY MODE: random-init mini BERT for a pipeline self-test. Results are NOT representative.")
        tok, model = build_tiny(Xtr, out_dir)
        lr = args.lr or 2e-3
    else:
        try:
            tok = AutoTokenizer.from_pretrained(args.model)
            model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2)
        except Exception as exc:
            sys.exit(f"Could not download '{args.model}' ({type(exc).__name__}). Check your internet connection and run again.")
        lr = args.lr or 3e-5
    model.to(device)

    weights = torch.tensor([len(ytr) / (2 * max((ytr == c).sum(), 1)) for c in (0, 1)], dtype=torch.float, device=device)
    lossf = torch.nn.CrossEntropyLoss(weight=weights)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    steps = args.epochs * int(np.ceil(len(Xtr) / args.batch))
    sched = get_linear_schedule_with_warmup(opt, int(0.1 * steps), steps)

    best = (1e9, None)
    t0 = time.time(); step = 0
    for ep in range(1, args.epochs + 1):
        model.train()
        order = np.random.permutation(len(Xtr))
        run = 0.0
        for i in range(0, len(order), args.batch):
            idx = order[i:i + args.batch]
            enc = tok([Xtr[j] for j in idx], return_tensors="pt", truncation=True, max_length=args.max_len, padding=True).to(device)
            loss = lossf(model(**enc).logits, torch.tensor(ytr[idx], device=device))
            loss.backward(); torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            run += loss.item(); step += 1
            if step % 25 == 0 or step == steps:
                el = time.time() - t0
                print(f"  epoch {ep}/{args.epochs}  step {step}/{steps}  loss {run / ((i // args.batch) + 1):.4f}  "
                      f"elapsed {el / 60:.1f} min  eta {el / step * (steps - step) / 60:.1f} min", flush=True)
        pv = predict_probs(model, tok, Xva, args.max_len, device)
        vloss = float(-np.mean(yva * np.log(pv + 1e-9) + (1 - yva) * np.log(1 - pv + 1e-9)))
        print(f"epoch {ep}: validation loss {vloss:.4f}  AP {average_precision_score(yva, pv):.4f}", flush=True)
        if vloss < best[0]:
            best = (vloss, copy.deepcopy({k: v.cpu() for k, v in model.state_dict().items()}))
    model.load_state_dict(best[1]); model.to(device)

    # ---- blend weight + thresholds from VALIDATION only
    tfidf = joblib.load(ROOT / "models" / "tfidf_logreg.joblib")
    col = list(tfidf.classes_).index(1)
    p_tf_va = tfidf.predict_proba(Xva)[:, col]
    p_bert_va = predict_probs(model, tok, Xva, args.max_len, device)
    grid = [round(w, 1) for w in np.arange(0, 1.01, 0.1)]
    scores = {w: average_precision_score(yva, (1 - w) * p_tf_va + w * p_bert_va) for w in grid}
    best_ap = max(scores.values())
    weight = min((w for w in grid if scores[w] >= best_ap - 1e-4), key=lambda w: abs(w - 0.5))   # prefer balanced among ties
    thr = tune_thresholds(yva, (1 - weight) * p_tf_va + weight * p_bert_va)
    print(f"blend weight (BERT share) = {weight}   thresholds = {thr}")

    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out_dir); tok.save_pretrained(out_dir)
    (out_dir / "blend.json").write_text(json.dumps({
        "weight": weight, "thresholds": thr, "max_len": args.max_len, "base_model": "tiny-from-scratch" if args.tiny else args.model,
        "tiny_selftest": bool(args.tiny), "epochs": args.epochs, "tuned_on": "validation"}, indent=2))

    # ---- report: TF-IDF vs BERT vs blend
    sets = {"test": te}
    for name in ("blind_test", "multilingual_test2", "hard_test"):
        f = ROOT / "data" / f"{name}.csv"
        if f.exists():
            sets[name] = pd.read_csv(f)
    report, rows = {}, []
    for name, d in sets.items():
        X, y = prep(d.text), d.label.astype(int).values
        p_tf = tfidf.predict_proba(X)[:, col]
        p_b = predict_probs(model, tok, X, args.max_len, device)
        for sysname, p, t in (("tfidf", p_tf, load_thr_tfidf()), ("bert", p_b, thr["review"]),
                              ("blend", (1 - weight) * p_tf + weight * p_b, thr["review"])):
            flag = p >= t
            tp, fp = int((flag & (y == 1)).sum()), int((flag & (y == 0)).sum())
            fn, tn = int((~flag & (y == 1)).sum()), int((~flag & (y == 0)).sum())
            prec, rec = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
            m = {"precision": prec, "recall": rec, "f1": 2 * prec * rec / max(prec + rec, 1e-9), "fpr": fp / max(fp + tn, 1),
                 "ap": float(average_precision_score(y, p))}
            report.setdefault(name, {})[sysname] = {k: round(v, 3) for k, v in m.items()}
            rows.append((name, sysname, m))
    Path(args.results).parent.mkdir(parents=True, exist_ok=True)
    Path(args.results).write_text(json.dumps({"blend_weight": weight, "thresholds": thr, "tiny_selftest": bool(args.tiny),
                                              "results": report}, indent=2))
    print(f"\n{'set':20}{'system':8}{'prec':>7}{'recall':>8}{'F1':>7}{'FPR':>7}")
    for name, s, m in rows:
        print(f"{name:20}{s:8}{m['precision']:7.3f}{m['recall']:8.3f}{m['f1']:7.3f}{m['fpr']:7.3f}")
    print(f"\nSaved model to {out_dir}\nRestart the app: the sidebar will now say 'Neural model: active'.")


def load_thr_tfidf():
    try:
        return json.loads((ROOT / "models" / "thresholds.json").read_text())["review"]
    except Exception:
        return 0.5


if __name__ == "__main__":
    main()
