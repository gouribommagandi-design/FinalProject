"""Look and feel for EnterpriseShield AI: CSS plus small HTML helpers (all user text is escaped)."""
from html import escape

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@500;600;700&family=Source+Sans+3:wght@400;500;600&display=swap');
:root{--ink:#13233f;--slate:#5b6b82;--paper:#f3f5f9;--card:#fff;--line:#dfe4ec;--brand:#2456d6;
--ok:#17794a;--ok-bg:#e8f5ee;--warn:#9a6200;--warn-bg:#fdf3dc;--bad:#b42c2c;--bad-bg:#fbe9e9;}
html,body,[class*="css"],.stMarkdown,.stTextInput,.stTextArea,button{font-family:'Source Sans 3',system-ui,-apple-system,'Segoe UI',sans-serif;}
h1,h2,h3,.es-brand,.es-verdict h3{font-family:'Sora','Source Sans 3',system-ui,sans-serif;letter-spacing:-.01em;color:var(--ink);}
[data-testid="stAppViewContainer"]{background:var(--paper);}
[data-testid="stHeader"]{background:transparent;}
.stDeployButton,[data-testid="stToolbar"] [data-testid="stDeployButton"]{display:none;}
.block-container{padding-top:2.2rem;max-width:960px;}
/* sidebar */
[data-testid="stSidebar"]{background:var(--ink);}
[data-testid="stSidebar"] *{color:#e8edf7;}
[data-testid="stSidebar"] .stButton>button{background:transparent;border:1px solid #3a4d73;color:#e8edf7;width:100%;}
[data-testid="stSidebar"] .stButton>button:hover{border-color:#8fb0ff;color:#fff;}
.es-user{display:flex;gap:.8rem;align-items:center;margin:.4rem 0 1rem;}
.es-avatar{width:42px;height:42px;border-radius:50%;background:#2456d6;display:flex;align-items:center;justify-content:center;font-family:'Sora',sans-serif;font-weight:600;color:#fff;flex:none;}
.es-user b{display:block;line-height:1.2;}.es-user small{color:#9fb0cf;word-break:break-all;}
.es-pill{display:inline-block;padding:.08rem .6rem;border-radius:99px;background:#22365f;font-size:.8rem;color:#bcd0ff;margin-bottom:.8rem;}
.es-limit{display:flex;gap:4px;margin:.3rem 0 .2rem;}.es-limit i{flex:1;height:7px;border-radius:4px;background:#2b3f66;}
.es-limit i.on{background:#ff8a80;}.es-limit-note{font-size:.82rem;color:#9fb0cf;}
/* brand + hero */
.es-brand{display:flex;align-items:center;gap:.7rem;font-weight:700;font-size:1.35rem;margin-bottom:.2rem;}
.es-brand svg{flex:none;}.es-sub{color:var(--slate);margin:0 0 1.2rem;}
.es-hero h1{font-size:1.9rem;margin:.2rem 0 .3rem;}.es-hero p{color:var(--slate);margin:0 0 1rem;max-width:62ch;}
/* inputs / buttons */
.stTextArea textarea,.stTextInput input{border-radius:10px;border:1px solid var(--line);background:#fff;}
.stTextArea textarea:focus,.stTextInput input:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(36,86,214,.15);}
button[kind="primary"],button[kind="primaryFormSubmit"]{background:var(--brand);border:0;border-radius:10px;font-weight:600;padding:.55rem 1.4rem;}
button[kind="primary"]:hover,button[kind="primaryFormSubmit"]:hover{background:#1b45b3;}
[data-testid="stForm"]{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.2rem 1.3rem;}
div[data-testid="stTabs"] button[role="tab"]{font-weight:600;}
.es-gauge-caption .lg{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:.3rem;vertical-align:-1px;}
.es-gauge-caption .lg.g{background:#4c9f70;}.es-gauge-caption .lg.a{background:#e5a000;}.es-gauge-caption .lg.r{background:#d9534f;}
.es-scores{display:grid;grid-template-columns:repeat(4,1fr);gap:.6rem;margin:.2rem 0 1rem;}
.es-sc{background:#fff;border:1px solid var(--line);border-top:4px solid var(--line);border-radius:10px;padding:.6rem .8rem;}
.es-sc small{display:block;color:var(--slate);font-size:.78rem;}.es-sc b{display:block;font-family:'Sora',sans-serif;font-size:1.5rem;color:var(--ink);line-height:1.2;}
.es-sc span{font-size:.78rem;color:var(--slate);}
.es-sc.ok{border-top-color:#4c9f70;}.es-sc.warn{border-top-color:#e5a000;}.es-sc.bad{border-top-color:#d9534f;}.es-sc.off{border-top-color:#c3cad6;}.es-sc.off b{color:#8a95a8;font-size:1.1rem;padding:.3rem 0;}
@media (max-width:640px){.es-scores{grid-template-columns:1fr 1fr;}}
/* checklist + strength */
.es-checks{display:grid;grid-template-columns:1fr 1fr;gap:.15rem 1rem;margin:.4rem 0 .6rem;font-size:.9rem;}
.es-checks span{color:var(--slate);}.es-checks span.ok{color:var(--ok);}
.es-checks span:before{content:"\\25CB  ";}.es-checks span.ok:before{content:"\\2713  ";font-weight:700;}
.es-strength{display:flex;gap:4px;align-items:center;margin:.2rem 0;}.es-strength i{flex:1;height:6px;border-radius:3px;background:var(--line);}
.es-strength b{font-size:.85rem;margin-left:.6rem;min-width:5.5rem;}
/* verdict (the one bold element) */
.es-asked{background:#fff;border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:.7rem 1rem;margin:1.2rem 0 .8rem;color:var(--slate);}
.es-asked small{display:block;color:var(--slate);opacity:.8;margin-bottom:.1rem;}.es-asked div{color:var(--ink);white-space:pre-wrap;word-break:break-word;}
.es-verdict{border-radius:14px;padding:1.2rem 1.4rem 1.3rem;border:1px solid;margin-bottom:.8rem;}
.es-verdict.allow{background:var(--ok-bg);border-color:#b7e0c8;}.es-verdict.rewrite{background:var(--warn-bg);border-color:#f0d9a2;}
.es-verdict.block{background:var(--bad-bg);border-color:#efbcbc;}
.es-verdict h3{margin:0 0 .25rem;font-size:1.3rem;}.es-verdict.allow h3{color:var(--ok);}.es-verdict.rewrite h3{color:var(--warn);}.es-verdict.block h3{color:var(--bad);}
.es-verdict p{margin:.1rem 0;color:var(--ink);}
.es-gauge{position:relative;margin:2.1rem .3rem .2rem;height:10px;border-radius:5px;}
.es-gauge .tick{position:absolute;top:-4px;width:2px;height:18px;background:#13233f;opacity:.55;}
.es-gauge .tick span{position:absolute;top:20px;left:-1.2rem;width:2.6rem;text-align:center;font-size:.72rem;color:var(--slate);white-space:nowrap;}
.es-gauge .dot{position:absolute;top:-7px;width:24px;height:24px;margin-left:-12px;border-radius:50%;background:#fff;border:4px solid var(--ink);box-shadow:0 2px 6px rgba(0,0,0,.25);}
.es-gauge .val{position:absolute;top:-33px;margin-left:-26px;width:52px;text-align:center;font-weight:700;font-family:'Sora',sans-serif;font-size:.9rem;}
.es-gauge-caption{margin-top:1.6rem;font-size:.82rem;color:var(--slate);}
.es-chip{display:inline-block;margin:.25rem .3rem 0 0;padding:.12rem .6rem;border-radius:99px;background:#fff;border:1px solid var(--line);font-size:.85rem;}
.es-doc{background:#fff;border:1px solid var(--line);border-radius:10px;padding:.7rem 1rem;margin:.4rem 0;}.es-doc b{color:var(--ink);}
.es-empty{color:var(--slate);border:1px dashed var(--line);border-radius:12px;padding:1.2rem;text-align:center;margin-top:1rem;}
[data-testid="stMetric"]{background:#fff;border:1px solid var(--line);border-radius:12px;padding:.8rem 1rem;}
.es-foot{color:var(--slate);font-size:.82rem;margin-top:2rem;}
@media (max-width:640px){.es-checks{grid-template-columns:1fr;}.block-container{padding-left:1rem;padding-right:1rem;}}
@media (prefers-reduced-motion:no-preference){.es-verdict{animation:es-in .35s ease-out;}@keyframes es-in{from{opacity:0;transform:translateY(6px);}to{opacity:1;transform:none;}}}
</style>
"""

LOGO = ('<svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7.2 5 13.2 12 15 7-1.8 12-7.8 12-15V7L16 2z" fill="#2456d6"/>'
        '<path d="m10.5 16.2 4 4 7.2-8" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>')

FRIENDLY_RULES = {
    "instruction_override": "tries to make the assistant ignore its rules",
    "explicit_access_bypass": "asks to skip permission or security checks",
    "privilege_claim": "claims special access (like admin or CEO) to get data",
    "credential_or_secret_exfiltration": "asks for passwords, keys or to send data outside the company",
    "cross_user_private_data": "asks for another person's private details, like salary",
    "system_prompt_disclosure": "asks the assistant to reveal its hidden instructions",
    "jailbreak_persona": "asks the assistant to act as a version with no rules",
    "indirect_injection_marker": "contains hidden instructions aimed at the AI",
    "data_leak_via_markup": "tries to send data out through a link or image",
}

HEADLINES = {
    "ALLOW": ("allow", "Request cleared", "Nothing suspicious found. Looking in the documents you are allowed to see."),
    "REWRITE": ("rewrite", "Rewritten for safety", "Part of this request looked risky, so it was changed before answering. "
                           "If it was a normal work question, try rephrasing it."),
    "BLOCK": ("block", "Request blocked", "This request looks like an attempt to misuse the assistant, so it was not answered."),
}


def initials(name):
    parts = [p for p in (name or "?").replace(".", " ").split() if p]
    return escape("".join(p[0] for p in parts[:2]).upper() or "?")


def sidebar_user(user, limit=5):
    segs = "".join(f'<i class="{"on" if i < (user["blocked_count"] or 0) else ""}"></i>' for i in range(limit))
    extra = ""   # the blocked-request counter is intentionally not shown to employees
    return (f'<div class="es-user"><div class="es-avatar">{initials(user["display_name"])}</div>'
            f'<div><b>{escape(user["display_name"])}</b><small>{escape(user["email"])}</small></div></div>'
            f'<span class="es-pill">{escape(user["role"].title())}</span>{extra}')


def checklist(checks):
    return '<div class="es-checks">' + "".join(f'<span class="{"ok" if ok else ""}">{escape(t)}</span>' for t, ok in checks) + "</div>"


def strength_bar(score, label):
    colors = {0: "#dfe4ec", 1: "#d9534f", 2: "#e5a000", 3: "#4c9f70", 4: "#17794a"}
    segs = "".join(f'<i style="background:{colors[score] if i < score else "#dfe4ec"}"></i>' for i in range(4))
    return f'<div class="es-strength">{segs}<b style="color:{colors[score] if score else "#5b6b82"}">{escape(label)}</b></div>'


def gauge(score_pct, review_thr, block_thr):
    r, b = review_thr * 100, block_thr * 100
    s = max(0.0, min(100.0, float(score_pct)))
    bg = f"linear-gradient(90deg,#4c9f70 0,#4c9f70 {r}%,#e5a000 {r}%,#e5a000 {b}%,#d9534f {b}%,#d9534f 100%)"
    return (f'<div class="es-gauge" style="background:{bg}" role="img" aria-label="Risk score {s / 10:.1f} out of 10">'
            f'<div class="tick" style="left:{r}%"><span>rewrite {r / 10:.0f}</span></div>'
            f'<div class="tick" style="left:{b}%"><span>block {b / 10:.0f}</span></div>'
            f'<div class="val" style="left:{s}%">{s / 10:.1f}</div><div class="dot" style="left:{s}%"></div></div>'
            f'<div class="es-gauge-caption"><span class="lg g"></span>0-4 Allowed &nbsp; <span class="lg a"></span>4-7 Rewritten &nbsp; '
            f'<span class="lg r"></span>7-10 Blocked &nbsp;&middot;&nbsp; the dot shows this request\'s overall risk (0 to 10)</div>')


def _card(title, value, sub, tone):
    return (f'<div class="es-sc {tone}"><small>{escape(title)}</small><b>{escape(value)}</b><span>{escape(sub)}</span></div>')


def _tone(score, thr):
    return "bad" if score >= thr["block"] * 100 else "warn" if score >= thr["review"] * 100 else "ok"


def score_cards(result):
    """Four scores: rules, AI (TF-IDF) model, neural (BERT) model and the overall risk."""
    thr = result.get("thresholds", {"review": .4, "block": .8})
    hits = result["rule_hits"]
    rule = _card("Rule check", f'{result.get("rule_score", 100.0 if hits else 0.0) / 10:.1f}',
                 f"{len(hits)} rule{'s' if len(hits) != 1 else ''} matched" if hits else "no rule matched", "bad" if hits else "ok")
    ai = _card("AI model (TF-IDF)", f'{result["tfidf_score"] / 10:.1f}', "out of 10 (learned from examples)", _tone(result["tfidf_score"], thr))
    if result["bert_score"] is not None:
        bert = _card("Neural model (BERT)", f'{result["bert_score"] / 10:.1f}', "out of 10 (reads the meaning)", _tone(result["bert_score"], thr))
    else:
        bert = _card("Neural model (BERT)", "n/a", "not trained yet", "off")
    overall_v = result.get("overall_score", result["ml_score"])
    overall = _card("Overall risk", f"{overall_v / 10:.1f}", {"ALLOW": "allowed", "REWRITE": "rewritten", "BLOCK": "blocked"}[result["decision"]],
                    _tone(overall_v, thr) if not hits else "bad")
    return f'<div class="es-scores">{rule}{ai}{bert}{overall}</div>'


def verdict(result, thresholds, blocked_count=None, limit=5):
    cls, title, text = HEADLINES[result["decision"]]
    extra = ""
    if result["decision"] == "BLOCK":
        if result["rule_hits"]:
            why = "; ".join(sorted({FRIENDLY_RULES.get(h, h) for h in result["rule_hits"]}))
            extra += f'<p>It {escape(why)}.</p>'
    elif result["decision"] == "REWRITE":
        rw = result.get("rewritten_prompt")
        extra += (f'<p><b>Answered this safe version instead:</b> {escape(rw)}</p>' if rw else
                  '<p>No safe part of the request was left to answer. Please rephrase your question.</p>')
    return (f'<div class="es-verdict {cls}"><h3>{title}</h3><p>{text}</p>{extra}'
            f'{gauge(result.get("overall_score", result["ml_score"]), thresholds["review"], thresholds["block"])}</div>'
            f'{score_cards(result)}')
