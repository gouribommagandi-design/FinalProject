"""Load a fine-tuned BERT/DistilBERT classifier (trained by train_bert.py) for use inside the firewall."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_DIR = ROOT / "models" / "bert_classifier"


def load_blend(model_dir=DEFAULT_DIR):
    """blend.json = {"weight": w, "thresholds": {"review":..,"block":..}, "max_len":..}; {} if missing."""
    try:
        return json.loads((Path(model_dir) / "blend.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def load_bert_predictor(model_dir=DEFAULT_DIR):
    """Return predict(text_or_list) -> probability (or list of probabilities) of 'malicious',
    or None when the model has not been trained or torch/transformers are not installed."""
    model_dir = Path(model_dir)
    if not (model_dir / "config.json").exists():
        return None
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
        model = AutoModelForSequenceClassification.from_pretrained(str(model_dir))
        model.eval()
        max_len = int(load_blend(model_dir).get("max_len", 128))

        def predict(texts, batch_size=16):
            single = isinstance(texts, str)
            items = [texts] if single else list(texts)
            out = []
            for i in range(0, len(items), batch_size):
                enc = tokenizer(items[i:i + batch_size], return_tensors="pt", truncation=True, max_length=max_len, padding=True)
                with torch.no_grad():
                    probs = torch.softmax(model(**enc).logits, dim=-1)[:, 1]
                out.extend(float(p) for p in probs)
            return out[0] if single else out

        return predict
    except Exception:
        return None
