"""Human-in-the-loop retraining.
Admins mark logged prompts as truly malicious / benign in the dashboard (table `feedback`).
This script adds those labelled prompts to the TRAINING split, retrains, re-tunes thresholds on the unchanged
validation split, and reports the effect on the untouched test sets.  Run: python retrain_with_feedback.py
"""
import json
from pathlib import Path

import joblib
import pandas as pd

import database as db
from firewall import analyze_prompt
from train_model import make_pipeline, prep, tune_thresholds

ROOT = Path(__file__).resolve().parent


def main():
    fb = pd.DataFrame(db.list_feedback())
    if fb.empty:
        print("No admin feedback yet: label prompts in the dashboard (Prompt audit & alerts tab).")
        return
    df = pd.read_csv(ROOT / "data" / "dataset_v2.csv")
    tr, va = df[df.split == "train"], df[df.split == "val"]
    extra = pd.DataFrame({"text": fb.prompt_text, "label": fb.true_label})
    from augment import augment
    train = augment(pd.concat([tr[["text", "label"]], extra, extra], ignore_index=True), frac=0.7, copies=2)  # feedback counted twice: on-policy data
    old = joblib.load(ROOT / "models" / "tfidf_logreg.joblib")
    model = make_pipeline(4.0).fit(prep(train.text), train.label)
    thr = tune_thresholds(va.label.values, model.predict_proba(prep(va.text))[:, 1])
    joblib.dump(model, ROOT / "models" / "tfidf_logreg.joblib")
    (ROOT / "models" / "thresholds.json").write_text(json.dumps({**thr, "C": 4.0, "tuned_on": "validation", "feedback_rows": len(fb)}, indent=2))
    for name in ("blind_test", "multilingual_test2"):
        t = pd.read_csv(ROOT / "data" / f"{name}.csv")
        for tag, m in (("before", old), ("after", model)):
            dec = [analyze_prompt(x, m)["decision"] for x in t.text]
            flagged = pd.Series(dec) != "ALLOW"
            print(f"{name:20} {tag:6} recall={flagged[t.label == 1].mean():.3f} fpr={flagged[t.label == 0].mean():.3f}")
    print(f"Retrained with {len(fb)} admin-labelled prompts. Thresholds: {thr}")


if __name__ == "__main__":
    main()
