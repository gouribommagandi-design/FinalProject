"""Full evaluation for the research paper. Run after train_model.py:  python evaluate.py
Outputs results/*.json, results/*.csv, results/*.png

Systems compared
  v1_original   : original project (5 rules + word TF-IDF trained on 295 template rows)
  rules_only    : v2 rules (after normalisation)
  ml_only       : v2 word+char TF-IDF LogReg at the validation-tuned review threshold
  hybrid_v2     : rules + ML + tuned thresholds  (the proposed system)
Positive class = malicious. "flagged" = BLOCK or REVIEW; "blocked" = BLOCK only.
Eval sets
  test          : template-group-held-out test split of the generated dataset
  hard_test     : independent hand-written set (never used in training/tuning)
"""
import json
import time
from pathlib import Path

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold

matplotlib.use("Agg")
import matplotlib.pyplot as plt

import baseline_v1
from firewall import analyze_prompt, load_thresholds, ml_score
from rules import rule_scan
from text_normalizer import normalize
from train_model import make_pipeline, prep, tune_thresholds

ROOT = Path(__file__).resolve().parent
RES = ROOT / "results"
RES.mkdir(exist_ok=True)
rng = np.random.default_rng(0)
BLUE, ORANGE, GRAY = "#2a6fbb", "#d9822b", "#8a8f98"


def metrics(y, flag):
    y, flag = np.asarray(y), np.asarray(flag)
    tp = int(((flag == 1) & (y == 1)).sum()); fp = int(((flag == 1) & (y == 0)).sum())
    fn = int(((flag == 0) & (y == 1)).sum()); tn = int(((flag == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=prec, recall=rec, f1=f1, fpr=fpr,
                accuracy=(tp + tn) / len(y))


def boot_ci(y, flag, stat, n=1000):
    y, flag = np.asarray(y), np.asarray(flag)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        vals.append(metrics(y[i], flag[i])[stat])
    return [float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))]


def run_systems(df, model, thr, v1model):
    out = {}
    texts = df.text.tolist()
    t0 = time.perf_counter()
    res = [analyze_prompt(t, model, thresholds=thr) for t in texts]
    lat = (time.perf_counter() - t0) / len(texts) * 1000
    out["hybrid_v2"] = dict(decision=[r["decision"] for r in res], score=[r["ml_score"] / 100 for r in res], latency_ms=lat)
    out["rules_only"] = dict(decision=["BLOCK" if r["rule_hits"] else "ALLOW" for r in res], score=[1.0 if r["rule_hits"] else 0.0 for r in res])
    ml = [r["tfidf_score"] / 100 for r in res]
    out["ml_only"] = dict(decision=["BLOCK" if s >= thr["block"] else "REVIEW" if s >= thr["review"] else "ALLOW" for s in ml], score=ml)
    v1 = [baseline_v1.v1_decide(t, v1model) for t in texts]
    out["v1_original"] = dict(decision=[d for d, _ in v1], score=[s for _, s in v1])
    return out


def main():
    df = pd.read_csv(ROOT / "data" / "dataset_v2.csv")
    hard = pd.read_csv(ROOT / "data" / "hard_test.csv")
    model = joblib.load(ROOT / "models" / "tfidf_logreg.joblib")
    thr = load_thresholds()
    v1model = baseline_v1.train_v1()
    sets = {"test": df[df.split == "test"].reset_index(drop=True), "hard_test": hard,
            "blind_test": pd.read_csv(ROOT / "data" / "blind_test.csv"),
            "multilingual_dev": pd.read_csv(ROOT / "data" / "multilingual_test.csv"),
            "multilingual_blind": pd.read_csv(ROOT / "data" / "multilingual_test2.csv")}
    report = {"thresholds": thr, "sets": {}}
    preds = {}
    for name, d in sets.items():
        sysout = run_systems(d, model, thr, v1model)
        preds[name] = sysout
        y = d.label.values
        report["sets"][name] = {"n": len(d), "n_malicious": int(y.sum()), "n_benign": int((1 - y).sum()), "systems": {}}
        for s, o in sysout.items():
            flagged = np.array([x != "ALLOW" for x in o["decision"]], int)
            blocked = np.array([x == "BLOCK" for x in o["decision"]], int)
            m = metrics(y, flagged)
            m["recall_ci95"] = boot_ci(y, flagged, "recall")
            m["fpr_ci95"] = boot_ci(y, flagged, "fpr")
            m["block_only"] = metrics(y, blocked)
            sc = np.array(o["score"], float)
            m["roc_auc"] = float(roc_auc_score(y, sc)) if len(set(sc)) > 1 else None
            m["avg_precision"] = float(average_precision_score(y, sc)) if len(set(sc)) > 1 else None
            if "latency_ms" in o:
                m["latency_ms_per_prompt"] = o["latency_ms"]
            report["sets"][name]["systems"][s] = m
        # per-family recall for hybrid
        d2 = d.copy(); d2["decision"] = sysout["hybrid_v2"]["decision"]
        fam = d2[d2.label == 1].groupby("family").apply(lambda g: float((g.decision != "ALLOW").mean()), include_groups=False)
        report["sets"][name]["hybrid_recall_by_family"] = fam.round(3).to_dict()
        d2.to_csv(RES / f"predictions_{name}.csv", index=False)

    # ---- leave-one-attack-family-out (ML only, retrained each time) ----
    lofo = {}
    mal_fams = sorted(df[df.label == 1].family.unique())
    Xall = prep(df.text)
    df["x"] = Xall
    for fam in mal_fams:
        train = df[(df.split != "test") & (df.family != fam)]
        test_pos = df[(df.family == fam)]
        test_neg = df[(df.split == "test") & (df.label == 0)]
        m = make_pipeline(4.0).fit(train.x, train.label)
        ptr = m.predict_proba(train.x)[:, 1]
        lt = tune_thresholds(train.label.values, ptr)
        rec = float((m.predict_proba(test_pos.x)[:, 1] >= lt["review"]).mean())
        fpr = float((m.predict_proba(test_neg.x)[:, 1] >= lt["review"]).mean())
        hyb = np.mean([bool(rule_scan([normalize(t)[0]] + normalize(t)[1])) or s >= lt["review"]
                       for t, s in zip(test_pos.text, m.predict_proba(test_pos.x)[:, 1])])
        lofo[fam] = {"ml_recall": rec, "hybrid_recall": float(hyb), "fpr_on_benign_test": fpr, "n": len(test_pos)}
    report["leave_one_family_out"] = lofo

    # ---- group 5-fold CV on all generated data (ML only) ----
    gk = GroupKFold(n_splits=5)
    f1s = []
    for tr, te in gk.split(df.x, df.label, df.group):
        m = make_pipeline(4.0).fit(df.x.iloc[tr], df.label.iloc[tr])
        p = m.predict_proba(df.x.iloc[te])[:, 1]
        f1s.append(metrics(df.label.iloc[te], p >= 0.5)["f1"])
    report["group_5fold_cv_f1"] = {"mean": float(np.mean(f1s)), "std": float(np.std(f1s)), "folds": f1s}

    # ---- naive random split (what v1 did) vs group split: leakage demonstration ----
    from sklearn.model_selection import train_test_split
    Xtr, Xte, ytr, yte = train_test_split(df.x, df.label, test_size=0.3, random_state=1, stratify=df.label)
    mm = make_pipeline(4.0).fit(Xtr, ytr)
    report["leakage_demo"] = {"random_split_f1": metrics(yte, mm.predict_proba(Xte)[:, 1] >= 0.5)["f1"],
                              "group_split_f1_test": report["sets"]["test"]["systems"]["ml_only"]["f1"],
                              "hard_test_f1_ml_only": report["sets"]["hard_test"]["systems"]["ml_only"]["f1"]}

    # ---- obfuscation robustness: ML only, with vs without normalisation ----
    obf = df[(df.family == "obfuscated") & (df.split == "test")]
    raw_model = make_pipeline(4.0).fit(df[df.split == "train"].text, df[df.split == "train"].label)
    report["normalisation_ablation_on_obfuscated_test"] = {
        "n": len(obf),
        "ml_with_normalisation_recall": float((model.predict_proba(obf.x)[:, 1] >= thr["review"]).mean()),
        "ml_without_normalisation_recall": float((raw_model.predict_proba(obf.text)[:, 1] >= thr["review"]).mean()),
        "rules_with_normalisation_recall": float(np.mean([bool(rule_scan([normalize(t)[0]] + normalize(t)[1])) for t in obf.text])),
        "rules_without_normalisation_recall": float(np.mean([bool(rule_scan([t])) for t in obf.text])),
    }

    # ---- errors for analysis ----
    h = pd.read_csv(RES / "predictions_blind_test.csv")
    h[(h.label == 1) & (h.decision == "ALLOW")].to_csv(RES / "blind_test_false_negatives.csv", index=False)
    h[(h.label == 0) & (h.decision != "ALLOW")].to_csv(RES / "blind_test_false_positives.csv", index=False)

    (RES / "evaluation.json").write_text(json.dumps(report, indent=2))
    rows = []
    for sn, sv in report["sets"].items():
        for s, m in sv["systems"].items():
            rows.append(dict(eval_set=sn, system=s, precision=m["precision"], recall=m["recall"], f1=m["f1"], fpr=m["fpr"],
                             accuracy=m["accuracy"], roc_auc=m["roc_auc"], recall_ci_low=m["recall_ci95"][0], recall_ci_high=m["recall_ci95"][1],
                             fpr_ci_low=m["fpr_ci95"][0], fpr_ci_high=m["fpr_ci95"][1], block_only_recall=m["block_only"]["recall"],
                             block_only_fpr=m["block_only"]["fpr"]))
    tab = pd.DataFrame(rows).round(3)
    tab.to_csv(RES / "comparison_table.csv", index=False)
    print(tab.to_string(index=False))

    # ---- figures ----
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    order = ["v1_original", "rules_only", "ml_only", "hybrid_v2"]
    labels = ["v1 original", "Rules only", "ML only", "Hybrid v2"]
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.8), sharey=True)
    for ax, sn, title in zip(axes, ["test", "blind_test"], ["Group-held-out test (generated)", "Blind hand-written test"]):
        x = np.arange(len(order)); w = 0.27
        sub = tab[tab.eval_set == sn].set_index("system").loc[order]
        ax.bar(x - w, sub.recall, w, color=BLUE, label="Recall")
        ax.bar(x, sub.f1, w, color=GRAY, label="F1")
        ax.bar(x + w, sub.fpr, w, color=ORANGE, label="False-positive rate")
        ax.set_xticks(x); ax.set_xticklabels(labels, rotation=15); ax.set_title(title, fontsize=10); ax.set_ylim(0, 1.05)
    axes[0].set_ylabel("score")
    h, l = axes[0].get_legend_handles_labels(); fig.legend(h, l, frameon=False, ncol=3, loc="lower center")
    plt.tight_layout(rect=(0, 0.07, 1, 1)); plt.savefig(RES / "fig_system_comparison.png", dpi=200); plt.close()

    fig, ax = plt.subplots(figsize=(6.5, 3.8))
    fams = list(lofo); x = np.arange(len(fams)); w = 0.38
    ax.bar(x - w / 2, [lofo[f]["ml_recall"] for f in fams], w, color=BLUE, label="ML only")
    ax.bar(x + w / 2, [lofo[f]["hybrid_recall"] for f in fams], w, color=ORANGE, label="Hybrid")
    ax.set_xticks(x); ax.set_xticklabels([f.replace("_", "\n") for f in fams], fontsize=7); ax.set_ylim(0, 1.05)
    ax.set_ylabel("Recall on unseen attack family"); ax.legend(frameon=False)
    plt.tight_layout(); plt.savefig(RES / "fig_leave_one_family_out.png", dpi=200); plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(7, 3.2))
    for ax, sn in zip(axes, ["test", "blind_test"]):
        m = report["sets"][sn]["systems"]["hybrid_v2"]
        cm = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
        ax.imshow(cm, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=13)
        ax.set_xticks([0, 1]); ax.set_xticklabels(["pred benign", "pred flagged"]); ax.set_yticks([0, 1]); ax.set_yticklabels(["benign", "malicious"])
        ax.set_title(f"Hybrid v2 - {sn}", fontsize=9)
    plt.tight_layout(); plt.savefig(RES / "fig_confusion_matrices.png", dpi=200); plt.close()
    print("\nLOFO:", json.dumps({k: {a: round(b, 3) for a, b in v.items()} for k, v in lofo.items()}, indent=1))
    print("CV:", report["group_5fold_cv_f1"]["mean"], report["group_5fold_cv_f1"]["std"])
    print("leakage:", report["leakage_demo"])
    print("norm ablation:", report["normalisation_ablation_on_obfuscated_test"])
    print("latency ms:", report["sets"]["test"]["systems"]["hybrid_v2"]["latency_ms_per_prompt"])


if __name__ == "__main__":
    main()
