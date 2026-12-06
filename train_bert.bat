@echo off
REM One-click neural model training for Windows. Needs internet once (downloads DistilBERT, about 250 MB).
cd /d "%~dp0"
echo Installing packages (first time only)...
python -m pip install --quiet torch transformers tokenizers scikit-learn pandas joblib
echo.
echo Training DistilBERT. This takes about 10-25 minutes on CPU. Do not close this window.
python train_model.py
python train_bert.py --epochs 3 --batch 16
echo.
echo Done. Close the app (Ctrl+C) and start it again:  streamlit run app.py
pause
