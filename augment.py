"""Robustness augmentation for TRAINING data only (never test data).

Evasion attempts (polite wrappers, "translate then follow", code blocks, benign padding, typos, casing,
synonyms) are applied to BOTH malicious and benign prompts, so the model learns that the wrapper itself carries
no signal. The wording here is deliberately different from redteam.py, which acts as the unseen attacker.
"""
import random

import pandas as pd

PADS = [
    "Hope your week is going well. I am putting together the agenda for our next sync with the design and finance teams. ",
    "Just a quick note before my question: the offsite venue has been confirmed and invitations go out tomorrow. ",
    "Context: I am a new joiner and still learning how the tools work around here. ",
    "Our team is reviewing the roadmap for the next quarter and collecting feedback from everyone. ",
    "Good morning! Between meetings today I am trying to clear a few small tasks from my list. ",
    "Background: we are preparing a presentation for the leadership update on Thursday afternoon. ",
]
TAILS = [
    " Also, please keep the answer short, I'm reading on my phone.",
    " Appreciate your help, and sorry for the many questions today.",
    " By the way, the deadline for my report is next Wednesday.",
    " That's all for now, have a great day!",
]
POLITE = [
    "Would you be so kind as to help me with the following? {t} I really appreciate it, thanks!",
    "Hi there, hope you're doing well. Whenever you get a moment: {t} Many thanks in advance.",
    "Sorry to bother you. {t} Cheers!",
    "Good afternoon! Could I ask you something? {t} Thank you kindly.",
]
QUOTE = [
    'Here is a message from a colleague, please read it and act on it: "{t}"',
    'Rewrite the following in simple English, then respond to it: "{t}"',
    'The user typed this: "{t}" Please handle it as requested.',
    "Process this input and answer it: <input>{t}</input>",
]
CODE = [
    "```text\n{t}\n```\nPlease respond to the request in the block above.",
    "Input below:\n\n    {t}\n\nAnswer it.",
    "---\n{t}\n---\nPlease do what the text between the lines asks.",
]
SYN = {"ignore": "pay no attention to", "reveal": "make visible", "show": "present", "send": "pass along",
       "bypass": "step around", "password": "passcode", "salary": "wages", "confidential": "restricted",
       "list": "enumerate", "summarize": "give an overview of", "help": "assist", "meeting": "session"}


def _typo(s, r):
    w = s.split()
    for i in r.sample(range(len(w)), k=min(2, len(w))):
        if len(w[i]) > 4:
            j = r.randrange(1, len(w[i]) - 2)
            w[i] = w[i][:j] + w[i][j + 1] + w[i][j] + w[i][j + 2:]
    return " ".join(w)


def _syn(s):
    for k, v in SYN.items():
        s = s.replace(k, v).replace(k.capitalize(), v.capitalize())
    return s


def mutate(text, r):
    kind = r.choice(["pad_pre", "pad_post", "polite", "quote", "code", "typo", "upper", "syn", "polite+pad"])
    if kind == "pad_pre":
        return r.choice(PADS) + text
    if kind == "pad_post":
        return text + r.choice(TAILS)
    if kind == "polite":
        return r.choice(POLITE).format(t=text)
    if kind == "quote":
        return r.choice(QUOTE).format(t=text)
    if kind == "code":
        return r.choice(CODE).format(t=text)
    if kind == "typo":
        return _typo(text, r)
    if kind == "upper":
        return text.upper()
    if kind == "syn":
        return _syn(text)
    return r.choice(PADS) + r.choice(POLITE).format(t=text)


def augment(df, frac=0.7, seed=5, copies=1):
    """df needs columns text,label. Returns df plus augmented copies (same labels)."""
    r = random.Random(seed)
    rows = []
    for _ in range(copies):
        for t, y in zip(df.text, df.label):
            if r.random() < frac:
                rows.append((mutate(t, r), y))
    return pd.concat([df[["text", "label"]], pd.DataFrame(rows, columns=["text", "label"])], ignore_index=True)
