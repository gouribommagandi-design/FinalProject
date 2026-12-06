"""Train the TF-IDF (word + character n-gram) logistic-regression classifier.

Protocol (no leakage):
  1. Split is by template GROUP (see build_dataset.py), so test phrasings are unseen.
  2. Hyper-parameter C is chosen on the validation split only.
  3. review/block thresholds are tuned on validation only (target FPR).
  4. The final model is refit on train only (val is NOT merged), so evaluate.py can report
     untouched test + hand-written hard-test numbers.
Run: python train_model.py
"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score
from sklearn.pipeline import FeatureUnion, Pipeline

from text_normalizer import normalize

ROOT = Path(__file__).resolve().parent
SEED = 42


def prep(series):
    out = []
    for t in series:
        clean, decoded = normalize(t)
        out.append(" ".join([clean] + decoded))
    return out


def make_pipeline(C=4.0):
    feats = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, strip_accents="unicode")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=3, max_features=60000)),
    ])
    return Pipeline([("tfidf", feats),
                     ("clf", LogisticRegression(C=C, max_iter=3000, class_weight="balanced", random_state=SEED))])


def tune_thresholds(y_val, p_val, target_review_fpr=0.05, target_block_fpr=0.005):
    """Pick the lowest thresholds meeting FPR targets on VALIDATION data."""
    neg = np.sort(p_val[y_val == 0])
    def thr_for(fpr):
        if len(neg) == 0:
            return 0.5
        k = int(np.ceil((1 - fpr) * len(neg))) - 1
        return float(min(0.999, neg[max(0, min(k, len(neg) - 1))] + 1e-6))
    review = max(0.30, thr_for(target_review_fpr))
    block = max(review + 0.10, thr_for(target_block_fpr), 0.80)
    return {"review": round(min(review, 0.70), 4), "block": round(min(block, 0.95), 4)}


def main():
    df = pd.read_csv(ROOT / "data" / "dataset_v2.csv")
    tr, va = df[df.split == "train"], df[df.split == "val"]
    from augment import augment   # robustness: wrappers/padding/typos on benign AND malicious TRAIN rows only
    tr_aug = augment(tr, frac=0.7, copies=2)
    Xtr, ytr, Xva = prep(tr_aug.text), tr_aug.label, prep(va.text)
    print(f"train rows: {len(tr)} original + {len(tr_aug) - len(tr)} augmented")

    best = None
    for C in [0.5, 1, 2, 4, 8, 16]:
        m = make_pipeline(C).fit(Xtr, ytr)
        p = m.predict_proba(Xva)[:, 1]
        ap = average_precision_score(va.label, p)
        f1 = f1_score(va.label, p >= 0.5)
        print(f"C={C:<5} val AP={ap:.4f} val F1@0.5={f1:.4f}")
        if best is None or (ap, f1) > best[0]:
            best = ((ap, f1), C, m)
    _, C, model = best
    p_val = model.predict_proba(Xva)[:, 1]
    thr = tune_thresholds(va.label.values, p_val)

    (ROOT / "models").mkdir(exist_ok=True)
    joblib.dump(model, ROOT / "models" / "tfidf_logreg.joblib")
    (ROOT / "models" / "thresholds.json").write_text(json.dumps({**thr, "C": C, "tuned_on": "validation"}, indent=2))
    print(f"Chosen C={C}; thresholds={thr}")
    print("Saved models/tfidf_logreg.joblib and models/thresholds.json  (run evaluate.py for the report)")


if __name__ == "__main__":
    main()
