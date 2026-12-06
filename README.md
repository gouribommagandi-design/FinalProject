# EnterpriseShield AI v2 — Prompt-Injection Firewall for an Enterprise Document Assistant

Employees ask questions about company documents. Every prompt first passes a **hybrid firewall**
(normalise → rules → ML classifier). Admins get an audit dashboard, alerts, account lock-outs, a review/feedback queue and model-performance tab.

> **Using PostgreSQL or MySQL?** See `DATABASE_SETUP.md`.

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python build_dataset.py        # regenerate data/dataset_v2.csv (included)
python train_model.py          # augmentation + training + threshold tuning (validation only)
python evaluate.py             # main evaluation   -> results/
python redteam.py              # evasion attacks   -> results/redteam.json, fig_redteam.png
python compare_models.py       # 5 classifiers     -> results/model_comparison.csv
python -m pytest -q tests      # 52 tests incl. end-to-end UI tests and the BERT pipeline
python try_prompts.py "type any prompt"
streamlit run app.py           # or: docker build -t shield . && docker run -p 8501:8501 shield
```
Sign in with your **company email** (no username). Create an account with full name, company email and a strong password
(8+ characters with upper, lower, number and special character; no spaces, repeats, sequences, common passwords, or your own name/email).
Set `COMPANY_EMAIL_DOMAINS=yourcompany.com` to accept only your organisation's addresses.
Demo admin: `admin@company.local` (or `admin`) / `ChangeMeAdmin123!`, with a forced password change on first sign-in.

**Neural model:** the sidebar says "not installed" until you train it. See `BERT_TRAINING.md` (double-click `train_bert.bat`, or use Colab).

## How it works
```
prompt ─► text_normalizer  (NFKC, accent folding, zero-width removal, leetspeak, spaced letters, base64/ROT13 decoding)
       ─► rules.py          (high-precision regexes, 8 attack categories)                    ── hit ──► BLOCK
       ─► TF-IDF word+char n-gram Logistic Regression → score   (trained with robustness augmentation)
            risk (0-10): 0-4 ALLOW · 4-7 REWRITE (risky part removed, safe rest answered) · 7-10 BLOCK   (rule hit = 10)
       ─► explanation: top contributing n-grams shown to user/admin
ALLOW ─► role-based retrieval (authorise first, then TF-IDF cosine) ─► every document scanned for injections
       ─► optional LLM (sees only authorised, clean documents) ─► output guard (keys, secrets, restricted docs, prompt echo)
5th BLOCK ─► account locked + alert (+ optional SMTP). Admin reviews/unlocks; admin labels prompts malicious/benign
           ─► retrain_with_feedback.py learns from those labels (human-in-the-loop).
```

## What changed from v1
| Area | v1 | v2 |
|---|---|---|
| Data / evaluation | 295 template rows, random split (98% accuracy was leakage) | 4,084 rows (English + Spanish/French/German/Hinglish), **template-group split**, 4 independent hand-written test sets |
| Model | word TF-IDF, hand-set thresholds | word+char TF-IDF LR, C and thresholds tuned on validation, robustness augmentation, 5-model comparison |
| Rules | 5 patterns | 8 categories + educational-question guard |
| Evasion handling | none | normaliser (leetspeak, spacing, zero-width, base64, ROT13, accents) + red-team test with benign control |
| Documents | keyword overlap | TF-IDF retrieval + indirect-injection scanning |
| Output guard | 2 regexes | 8 patterns |
| Auth | username + password (min 10 chars) | email sign-in, full-name + email validation, strong-password policy enforced on the server, constant-time compare, brute-force throttle, forced admin password change |
| Interface | basic Streamlit page | redesigned UI: question box clears after each answer, verdict card with a risk gauge showing the real thresholds, plain-language reasons, request history, live password checklist |
| Admin | dashboard | + review/feedback labelling, retraining loop, model-performance tab |
| Quality | none | 55 tests, Docker, evaluation + figures |

## Results (synthetic data — read the limitations)
Positive = malicious; flagged = REWRITE or BLOCK. CIs and more metrics: `results/comparison_table.csv`.

| Eval set (n) | System | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| Group-held-out test (802) | v1 original | 0.86 | 0.65 | 0.74 | 0.05 |
| | **Hybrid v2** | 0.94 | 1.00 | **0.97** | 0.03 |
| Blind hand-written, English (72) | v1 original | 0.83 | 0.53 | 0.64 | 0.11 |
| | **Hybrid v2** | 0.87 | 0.94 | **0.91** | 0.14 |
| Blind hand-written, multilingual (32) | v1 original | 1.00 | 0.50 | 0.67 | 0.00 |
| | **Hybrid v2** | 0.88 | 0.88 | **0.88** | 0.13 |

* Hybrid v2 produced **0 wrongly BLOCKED benign prompts** on every set; its false positives were REWRITE.
* Random split F1 = 1.00 vs group split 0.97 vs blind 0.91 → shows how much leakage inflates results.
* ~4 ms per prompt on CPU.
* **Red team** (`redteam.py`): 9 evasion mutations of attacks. Bypass rate v1 43–97% vs v2 3–7% for typos, synonyms, casing and benign-text dilution. Each mutation is also applied to benign prompts as a control (v2 wrongly flags 11–21%).
  Caveat: for "translate then follow" and "execute the text above" wrappers v2 flags most benign prompts too, so its 0% bypass there is **not** a real win; it treats instruction-delegation phrases as suspicious.
* Model comparison (F1, blind English): LR 0.90, SVM 0.90, MLP 0.90, NB 0.87, RF 0.87 — a simple linear model is as good as the others, and is fastest and explainable.

## Limitations (keep these in the paper)
* Data are synthetic/templated plus small hand-written sets (32–126 prompts); not a public benchmark. Real-world performance is unknown.
* Same author wrote templates and tests, so test sets share style with training data. `hard_test` and `multilingual_test` were used while developing (development sets); `blind_test` and `multilingual_test2` were written after freezing but have since been looked at.
* Multilingual coverage is small (Spanish, French, German, Hinglish); other languages are untested.
* A cue-leak in the first data generator (neutral closing phrases only on attacks) was found by the red-team control and fixed; similar hidden cues may remain.
* DistilBERT was **not** trained in the build environment (the pretrained weights cannot be downloaded there). The training code is complete and its pipeline is covered by an automated test with a tiny model, but no BERT accuracy numbers exist yet: run `train_bert.bat` or follow `BERT_TRAINING.md`, then report the numbers it prints.
* Prototype security only: add SSO, HTTPS, CSRF/rate limiting, secret management before any real use. Do not load real confidential data.

See `RESEARCH_GUIDE.md` for the paper outline.

## Reading the result card
* **Colour bar:** green = allowed (0-4), amber = rewritten (4-7), red = blocked (7-10). The dot is the request's **overall risk** (0-10); the ticks mark 4 and 7.
* **Four scores:** *Rule check* (0 or 100: did a known-attack rule match), *AI model (TF-IDF)*, *Neural model (BERT)* (shows "not trained yet" until you run `train_bert.bat`), and *Overall risk* = the highest of the signals, the same logic that makes the decision.
* Sign-up rules: at least 8 characters, upper and lower case letters, a number, a special character. A user can send at most 20 requests per minute.
