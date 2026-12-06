# Training the BERT (DistilBERT) model

The app works without it (TF-IDF + rules). Training adds a neural model that is blended with TF-IDF.
Pretrained weights must be downloaded once from huggingface.co, so you need internet.

## Option A: your Windows laptop (CPU, ~10-25 min)
Double-click `train_bert.bat` (or run in the VS Code terminal):
```
python -m pip install torch transformers tokenizers
python train_model.py
python train_bert.py --epochs 3 --batch 16
streamlit run app.py
```
When it works the app sidebar says **Neural model: active**.

## Option B: free Google Colab GPU (~3 min) - easiest
Open `Train_BERT_Colab.ipynb` in Colab (File -> Upload notebook), choose a T4 GPU, press Runtime -> Run all, upload the project zip when asked, and unzip the `bert_trained.zip` it downloads into your project. Manual steps if you prefer:
1. Zip this folder, open colab.research.google.com, Runtime -> Change runtime type -> T4 GPU.
2. Upload the zip, then run:
```
!unzip -q EnterpriseShieldAI_v2.zip && cd esai && pip -q install torch transformers tokenizers && python train_model.py && python train_bert.py --epochs 3 --batch 32 --max-len 128
```
3. Download `esai/models/bert_classifier` and `esai/results/bert_results.json`; put them in the same places in your project.

## What the script reports
`results/bert_results.json` + a printed table: TF-IDF only vs BERT only vs blend, on the test split and on the hand-written
blind sets. The blend weight and thresholds are chosen on validation data only. Use these numbers in the paper
(report honestly even if BERT is not better: with templated data a linear model is often as good).

## Notes
* `python train_bert.py --tiny` trains a tiny random BERT offline to test the code path. It is NOT a real model.
* If you see `Could not download`, check your internet/proxy and rerun.
* Out of memory: use `--batch 8 --max-len 64`.
