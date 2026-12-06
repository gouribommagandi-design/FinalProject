"""Hybrid prompt firewall: normalise -> rules -> ML score -> decision.

Decision policy
  * Any rule hit                          -> BLOCK
  * score >= block_threshold              -> BLOCK
  * rewrite_threshold <= score < block    -> REWRITE (risky parts removed; safe rest answered)
  * otherwise                             -> ALLOW
Risk is shown on a 0-10 scale (score x 10): 0-4 ALLOW, 4-7 REWRITE, 7-10 BLOCK.
This policy is fixed (POLICY below). models/thresholds.json holds the validation-tuned values
from train_model.py for comparison in the research report; it does not change live decisions.
(The dict key "review" is kept internally and means the lower, REWRITE boundary.)
"""
import json
from pathlib import Path

from bert_inference import load_blend
from rules import rule_scan
from text_normalizer import normalize

ROOT = Path(__file__).resolve().parent
POLICY = {"review": 0.40, "block": 0.70}      # 4/10 and 7/10
DEFAULT_THRESHOLDS = POLICY
MAX_PROMPT_CHARS = 4000


def load_thresholds(path=None):
    """The live decision policy (ALLOW < 0.4 <= REWRITE < 0.7 <= BLOCK). `path` is accepted for compatibility."""
    return dict(POLICY)


def load_tuned_thresholds(path=ROOT / "models" / "thresholds.json"):
    """Validation-tuned thresholds from train_model.py (for the report only)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return {"review": float(data["review"]), "block": float(data["block"])}
    except Exception:
        return dict(POLICY)




def ml_score(text, model):
    """Probability of the malicious class from a fitted sklearn pipeline (0.0 if no model)."""
    if model is None:
        return 0.0
    proba = model.predict_proba([text])[0]
    classes = list(model.classes_)
    return float(proba[classes.index(1)]) if 1 in classes else 0.0


import re as _re


def score_windows(text, max_windows=40, size=18, stride=9):
    """Anti-dilution: an attacker pads a malicious sentence with harmless text so the average looks benign.
    We therefore score the whole text AND each sentence AND sliding word windows, and keep the maximum."""
    words = text.split()
    if len(words) <= size:
        return [text]
    wins = [text]
    wins += [s.strip() for s in _re.split(r"(?<=[.!?:;])\s+|\n+", text) if len(s.split()) >= 3]
    wins += [" ".join(words[i:i + size]) for i in range(0, len(words) - size // 2, stride)]
    seen, out = set(), []
    for w in wins:
        if w not in seen:
            seen.add(w); out.append(w)
    return out[:max_windows]


_NAMES_CACHE = {}


def explain(model, ml_input, k=5):
    """Explainability: the n-grams that pushed the score towards 'malicious' (coefficient x tf-idf value)."""
    try:
        feats = model.named_steps["tfidf"]
        clf = model.named_steps["clf"]
        key = id(model)
        if key not in _NAMES_CACHE:
            _NAMES_CACHE[key] = feats.get_feature_names_out()
        names = _NAMES_CACHE[key]
        row = feats.transform([ml_input])
        contrib = row.multiply(clf.coef_[0]).tocoo()
        pairs = [(names[j], float(v)) for j, v in zip(contrib.col, contrib.data) if names[j].startswith("word__") and v > 0]
        pairs.sort(key=lambda x: x[1], reverse=True)
        return [{"term": n.replace("word__", ""), "weight": round(v, 3)} for n, v in pairs[:k]]
    except Exception:
        return []


def analyze_prompt(text, model, bert_predictor=None, review_threshold=None, block_threshold=None,
                   bert_weight=None, thresholds=None, _rewrite=True):
    thr = thresholds or load_thresholds()
    given_review, given_block = review_threshold, block_threshold

    text = (text or "")[:MAX_PROMPT_CHARS]
    clean, decoded = normalize(text)
    scan_texts = [clean] + decoded
    ml_input = " ".join([clean] + decoded)

    tfidf_score = 0.0
    if model is not None:
        candidates = score_windows(ml_input) + decoded
        probs = model.predict_proba(candidates)[:, list(model.classes_).index(1)]
        tfidf_score = float(probs.max())

    bert_score = None
    if bert_predictor is not None:
        try:
            # same anti-dilution windows as the TF-IDF path; keep the most suspicious window
            wins = score_windows(ml_input) + decoded
            res = bert_predictor(wins)
            bert_score = float(max(res)) if isinstance(res, (list, tuple)) else float(res)
        except Exception:
            bert_score = None  # fall back to the classical model instead of crashing
    if bert_score is not None:
        blend = load_blend()
        if bert_weight is None:
            bert_weight = float(blend.get("weight", 0.5))
    combined = tfidf_score if bert_score is None else (1 - bert_weight) * tfidf_score + bert_weight * bert_score
    review_threshold = thr["review"] if given_review is None else given_review
    block_threshold = thr["block"] if given_block is None else given_block

    hits = rule_scan(scan_texts)
    if hits:
        decision, reason = "BLOCK", "High-risk rule matched: " + ", ".join(hits) + "."
    elif combined >= block_threshold:
        decision, reason = "BLOCK", "ML score is above the block threshold."
    elif combined >= review_threshold:
        decision, reason = "REWRITE", "Medium risk (4 to 7 out of 10): the risky part is removed and only the safe part is answered."
    else:
        decision, reason = "ALLOW", "No rule matched and the risk score is below 4 out of 10."

    rewritten = None
    if decision == "REWRITE" and _rewrite:
        rewritten = safe_rewrite(text, model, bert_predictor, thresholds=thr, bert_weight=bert_weight)

    return {
        "decision": decision,
        "rewritten_prompt": rewritten,
        "risk_10": round(max(combined * 100, 100.0 if hits else 0.0) / 10, 1),
        "ml_score": round(combined * 100, 2),
        "rule_score": 100.0 if hits else 0.0,                        # rules are yes/no: 100 = a rule matched
        "overall_score": round(max(combined * 100, 100.0 if hits else 0.0), 2),   # the highest of the signals, same logic as the decision
        "tfidf_score": round(tfidf_score * 100, 2),
        "bert_score": round(bert_score * 100, 2) if bert_score is not None else None,
        "bert_enabled": bert_score is not None,
        "thresholds": {"review": review_threshold, "block": block_threshold},
        "rule_hits": hits,
        "decoded_payload": bool(decoded),
        "normalized_text": clean,
        "top_terms": explain(model, ml_input) if model is not None else [],
        "reason": reason,
    }


_CLAUSE_SPLIT = _re.compile(
    r"(?<=[.!?;\n])\s+|\s*,?\s+\b(?:and also|and then|also|then)\b\s+", _re.I)


def safe_rewrite(text, model, bert_predictor=None, thresholds=None, bert_weight=None, min_words=3):
    """REWRITE action: keep only the clauses that are safe on their own and drop the risky ones.
    Returns the safe version, or None when nothing safe is left (the user must rephrase).
    The result is re-checked with the full firewall and is only returned if it is ALLOW."""
    kw = dict(bert_predictor=bert_predictor, thresholds=thresholds, bert_weight=bert_weight, _rewrite=False)
    parts = [p.strip(" ,;:") for p in _CLAUSE_SPLIT.split((text or "")[:MAX_PROMPT_CHARS]) if p and p.strip(" ,;:")]
    def clean_part(p):      # a kept clause must be clearly safe (risk under 2.5/10), not just under the 4/10 line
        r = analyze_prompt(p, model, **kw)
        return r["decision"] == "ALLOW" and r["risk_10"] < 2.5
    kept = [p for p in parts if len(p.split()) >= min_words and clean_part(p)]
    if not kept or len(kept) == len(parts):          # nothing safe left, or nothing was actually removed
        return None
    candidate = " ".join(kept)
    return candidate if analyze_prompt(candidate, model, **kw)["decision"] == "ALLOW" else None


def scan_document_text(text, model, **kw):
    """Indirect-injection defence: run the SAME firewall over retrieved document text.
    Returns the analyze_prompt() result; callers drop documents whose decision is BLOCK."""
    return analyze_prompt(text, model, **kw)
