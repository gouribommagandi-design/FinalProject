# Research paper guide — EnterpriseShield AI

## Suggested title
"A Hybrid Rule–ML Firewall with Input Normalisation and Retrieval-Time Document Scanning for Prompt-Injection Defence in Enterprise Document Assistants"
(Check recent literature before claiming novelty — hybrid rule+ML detectors exist. Your defensible contribution is the *combination* in an RBAC enterprise-RAG setting plus an honest leakage-aware evaluation.)

## Research questions
1. How much does template leakage inflate reported accuracy of prompt-injection classifiers? (random split F1 = 1.00 vs group split 0.97 vs blind hand-written 0.91)
2. Do rules, ML, and hybrid complement each other? (rules: precision 1.0 but recall 0.36–0.71; ML: recall ↑ but FPs; hybrid)
3. Does input normalisation matter? (rules recall on obfuscated test: 0.36 → 0.67 with normalisation)
4. What is the operating cost (false REVIEW rate, latency)?

## Method section (maps to the code)
Dataset construction `build_dataset.py` · group split · normaliser `text_normalizer.py` · rules `rules.py` · model `train_model.py` · threshold tuning on validation · evaluation `evaluate.py` · baseline `baseline_v1.py`.

## Results to report
Use `results/comparison_table.csv` (precision/recall/F1/FPR with 95% bootstrap CIs), `fig_system_comparison.png`, `fig_confusion_matrices.png`, `fig_leave_one_family_out.png`, error lists `results/blind_test_false_*.csv`.
Key honest statements: blind English test hybrid F1 0.91 (recall 0.94, FPR 0.14 flagged / 0 blocked); v1 baseline F1 0.64; multilingual blind F1 0.88. Also report `results/model_comparison.csv`, `fig_redteam.png` (with the benign-control caveat), and the cue-leak finding (a dataset artifact found by the red-team control) as a methodological lesson.

## Threats to validity (a reviewer will ask)
Synthetic data; small n; author-written test sets (same author as training templates → bias); English only; no adaptive attacker; thresholds depend on the data's class balance.

## To make the paper stronger (in priority order)
1. Add public datasets run on your own machine (e.g. deepset/prompt-injections, Lakera/gandalf, HackAPrompt, BIPIA for indirect injection, jackhhao/jailbreak-classification) — HuggingFace was blocked in my environment. Check licences and cite them.
2. Run `train_bert.py` (DistilBERT) and compare: rules / TF-IDF / BERT / hybrid.
3. Have 2–3 other people write a fresh test set (inter-annotator agreement).
4. Add an adaptive-attack experiment (attackers rewrite blocked prompts).
5. More languages and a larger multilingual set.
6. Measure end-to-end: attack success rate against an LLM with and without the firewall.

## Background papers to look up (verify details before citing)
Perez & Ribeiro 2022 "Ignore Previous Prompt"; Greshake et al. 2023 "Not what you've signed up for" (indirect injection); Liu et al. 2023 "Prompt Injection attack against LLM-integrated Applications"; Yi et al. 2023 BIPIA; Toyer et al. 2023 Tensor Trust; Schulhoff et al. 2023 HackAPrompt; OWASP Top 10 for LLM Applications.
