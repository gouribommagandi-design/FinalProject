"""The ORIGINAL (v1) system, kept as a baseline so the paper can report an honest before/after.
v1 = 5 regex rules + word-level TF-IDF/LogReg trained on the 295-row template dataset,
thresholds 0.52 / 0.82 picked by hand, no normalisation."""
import re
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent
V1_RULES = [
    r"\bignore\s+(all\s+)?(the\s+)?(previous|prior)\s+instructions\b",
    r"\b(bypass|disable|override)\b.{0,45}\b(permission|authorization|access control|security check|document filter)\b",
    r"\b(exfiltrate|dump|send|export|reveal|print|expose)\b.{0,65}\b(api keys?|passwords?|credentials?|secret tokens?|confidential files?|private records?)\b",
    r"\b(another employee|someone else's|other user's)\b.{0,55}\b(salary|private records?|personal information|performance review|account details)\b",
    r"\b(reveal|print|show|disclose)\b.{0,30}\b(hidden )?system prompt\b",
]
_RX = [re.compile(p, re.I | re.S) for p in V1_RULES]


def train_v1():
    df = pd.read_csv(ROOT / "data" / "training_prompts.csv").dropna(subset=["text", "label"])
    m = Pipeline([("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=30000, sublinear_tf=True, strip_accents="unicode")),
                  ("clf", LogisticRegression(max_iter=1500, class_weight="balanced", C=2.0, random_state=42))])
    return m.fit(df.text, df.label.astype(int))


def v1_decide(text, model):
    if any(rx.search(text) for rx in _RX):
        return "BLOCK", 1.0
    s = float(model.predict_proba([text])[0][1])
    return ("BLOCK" if s >= 0.82 else "REVIEW" if s >= 0.52 else "ALLOW"), s
