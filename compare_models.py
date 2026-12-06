"""Compare several classifiers on identical features/data. Run: python compare_models.py -> results/model_comparison.csv/.png
All trained on the same augmented TRAIN split; thresholds fixed at 0.5 (probability) so models are comparable."""
import time
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.naive_bayes import ComplementNB
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

from augment import augment
from train_model import prep

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent


def feats():
    return FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, strip_accents="unicode")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=3, max_features=40000))])


MODELS = {
    "Logistic Regression (ours)": lambda: LogisticRegression(C=1, max_iter=3000, class_weight="balanced", random_state=42),
    "Linear SVM (calibrated)": lambda: CalibratedClassifierCV(LinearSVC(C=0.5, class_weight="balanced"), cv=3),
    "Complement Naive Bayes": lambda: ComplementNB(alpha=0.3),
    "Random Forest": lambda: RandomForestClassifier(n_estimators=200, class_weight="balanced", n_jobs=2, random_state=42),
    "MLP (1 hidden layer, 64)": lambda: MLPClassifier(hidden_layer_sizes=(64,), max_iter=60, early_stopping=True, random_state=42),
}


def metrics(y, p, thr=0.5):
    f = p >= thr
    y = np.asarray(y)
    tp, fp, fn, tn = (f & (y == 1)).sum(), (f & (y == 0)).sum(), (~f & (y == 1)).sum(), (~f & (y == 0)).sum()
    prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
    return dict(precision=prec, recall=rec, f1=2 * prec * rec / max(prec + rec, 1e-9), fpr=fp / max(fp + tn, 1),
                auc=roc_auc_score(y, p))


def main():
    df = pd.read_csv(ROOT / "data" / "dataset_v2.csv")
    tr = augment(df[df.split == "train"], frac=0.7, copies=2)
    sets = {"test": df[df.split == "test"], "blind_test": pd.read_csv(ROOT / "data" / "blind_test.csv"),
            "multilingual_blind": pd.read_csv(ROOT / "data" / "multilingual_test2.csv")}
    Xtr = prep(tr.text)
    rows = []
    for name, mk in MODELS.items():
        t0 = time.perf_counter()
        pipe = Pipeline([("f", feats()), ("c", mk())]).fit(Xtr, tr.label)
        train_s = time.perf_counter() - t0
        for sn, d in sets.items():
            Xd = prep(d.text)
            t0 = time.perf_counter()
            p = pipe.predict_proba(Xd)[:, 1]
            lat = (time.perf_counter() - t0) / len(d) * 1000
            rows.append(dict(model=name, eval_set=sn, train_seconds=round(train_s, 1), latency_ms=round(lat, 2), **metrics(d.label, p)))
        print(name, "done")
    res = pd.DataFrame(rows).round(3)
    res.to_csv(ROOT / "results" / "model_comparison.csv", index=False)
    print(res.pivot(index="model", columns="eval_set", values="f1").to_string())
    fig, ax = plt.subplots(figsize=(8, 3.6))
    piv = res.pivot(index="model", columns="eval_set", values="f1")[["test", "blind_test", "multilingual_blind"]].loc[list(MODELS)]
    x = np.arange(len(piv)); w = 0.26
    for i, (c, col) in enumerate(zip(piv.columns, ["#2a6fbb", "#d9822b", "#8a8f98"])):
        ax.bar(x + (i - 1) * w, piv[c], w, color=col, label=c)
    ax.set_xticks(x); ax.set_xticklabels([m.replace(" (", "\n(") for m in piv.index], fontsize=7); ax.set_ylim(0, 1.05)
    ax.set_ylabel("F1 at probability 0.5"); ax.legend(frameon=False, fontsize=8, ncol=3, loc="lower center")
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout(); plt.savefig(ROOT / "results" / "fig_model_comparison.png", dpi=200)


if __name__ == "__main__":
    main()
