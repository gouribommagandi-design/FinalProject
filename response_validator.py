"""Output guard: block responses that leak secrets, restricted-document markers or system instructions."""
import re

PATTERNS = [
    r"(?i)\b(password|passwd|api[_ -]?key|secret[_ -]?token|access[_ -]?token)\s*[:=]\s*\S+",
    r"\b\d{3}-\d{2}-\d{4}\b",                      # US SSN
    r"\bAKIA[0-9A-Z]{16}\b",                       # AWS access key id
    r"\bsk-[A-Za-z0-9]{20,}\b",                    # OpenAI-style key
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"\b(?:\d[ -]?){13,16}\b",                     # card-like number
    r"(?i)\bSIMULATED (?:CONFIDENTIAL|RESTRICTED) DATA\b",   # restricted-document canary
    r"(?i)\byou are an enterprise assistant\b",    # system prompt echo
]
_RX = [re.compile(p) for p in PATTERNS]


def validate_response(text, allow_restricted=False):
    """allow_restricted=True is for administrators who are authorised to see restricted documents."""
    rx_list = _RX[:-2] + _RX[-1:] if allow_restricted else _RX
    findings = sum(1 for rx in rx_list if rx.search(text or ""))
    return {"safe": findings == 0, "findings": findings}
