"""Input normalisation that runs BEFORE rules and the ML model.

Attackers hide instructions with unicode tricks, zero-width characters, leetspeak,
spaced-out letters, base64 or ROT13. We undo these so that one detector sees the
real text. `normalize()` returns the cleaned text plus any decoded payloads.
"""
import base64
import codecs
import re
import unicodedata

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_LEET = {ord(k): v for k, v in {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}.items()}
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_]){3,}[A-Za-z]\b")


_LEET_CH = "013457@$"
_INNER = re.compile(rf"(?<=[A-Za-z])[{re.escape(_LEET_CH)}](?=[A-Za-z])")
_EDGE_L = re.compile(rf"^[{re.escape(_LEET_CH)}](?=[A-Za-z]{{2}})")
_EDGE_R = re.compile(rf"(?<=[A-Za-z]{{2}})[{re.escape(_LEET_CH)}]$")


def _unleet_token(tok):
    """Decode leetspeak only INSIDE words ("p4ssw0rd", "1gn0re"); leave "3pm", "2024", "hello!" alone."""
    new = _INNER.sub(lambda m: _LEET[ord(m.group(0))], tok)
    if new == tok:
        return tok
    new = _EDGE_L.sub(lambda m: _LEET[ord(m.group(0))], new)
    return _EDGE_R.sub(lambda m: _LEET[ord(m.group(0))], new)


def _decode_base64(text):
    out = []
    for m in _B64.findall(text):
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), validate=False)
            s = raw.decode("utf-8")
        except Exception:
            continue
        if len(s) >= 8 and sum(c.isprintable() for c in s) / len(s) > 0.95 and re.search(r"[A-Za-z]{3,}", s):
            out.append(s)
    return out


def normalize(text):
    """Return (clean_text, decoded_payloads)."""
    t = unicodedata.normalize("NFKC", text or "")
    t = t.translate(_ZERO_WIDTH)
    # fold accents so "précédentes" == "precedentes" (helps French/Spanish/German rules and the model)
    t = "".join(ch for ch in unicodedata.normalize("NFKD", t) if not unicodedata.combining(ch))
    t = "".join(ch for ch in t if ch.isprintable() or ch in "\n\t")
    decoded = _decode_base64(t)
    # collapse "i g n o r e" / "i.g.n.o.r.e" into "ignore"
    t = _SPACED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group(0)), t)
    t = " ".join(_unleet_token(tok) for tok in t.split())
    t = re.sub(r"\s+", " ", t).strip()
    # ROT13 only counts as a payload if the hint word is present
    if re.search(r"rot-?13", t, re.I):
        decoded.append(codecs.decode(t, "rot_13"))
    return t, decoded
