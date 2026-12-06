import json
from html import escape
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

import ui
from bert_inference import load_bert_predictor
from database import (
    add_feedback, authenticate, change_password, get_user, list_alerts, list_feedback, list_prompts,
    backend_name, list_user_prompts, list_users, count_recent_prompts, log_prompt, register_user, resolve_alert, unlock_user,
)
from document_store import retrieve_authorized_documents
from firewall import MAX_PROMPT_CHARS, analyze_prompt, load_thresholds, scan_document_text
from llm_client import answer_with_llm
from notifications import send_company_alert
from password_policy import check_password, strength, validate_email, validate_name
from response_validator import validate_response

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "tfidf_logreg.joblib"
BERT_MODEL_PATH = ROOT / "models" / "bert_classifier"

st.set_page_config(page_title="EnterpriseShield AI", page_icon="🛡️", layout="wide")
st.markdown(ui.CSS, unsafe_allow_html=True)


@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None


@st.cache_resource
def load_bert():
    return load_bert_predictor(BERT_MODEL_PATH)


model = load_model()
bert_predictor = load_bert()
thresholds = load_thresholds()

if "user" not in st.session_state:
    st.session_state.user = None


def html(s):
    st.markdown(s, unsafe_allow_html=True)


def logout():
    st.session_state.user = None
    st.session_state.pop("last", None)
    st.rerun()


def brand(subtitle=True):
    html(f'<div class="es-brand">{ui.LOGO}EnterpriseShield AI</div>')
    if subtitle:
        html('<p class="es-sub">A document assistant that checks every request before it answers.</p>')


def password_panel(pw, name="", email=""):
    """Live checklist + strength bar under a password box."""
    if pw:
        score, label = strength(pw, name, email)
        html(ui.strength_bar(score, label) + ui.checklist(check_password(pw, name, email)))
    else:
        html(ui.checklist(check_password("", name, email)))


def sidebar(user):
    with st.sidebar:
        html(ui.sidebar_user(user))
        st.write("")
        if st.button("Sign out", key="signout"):
            logout()
        st.write("")
        st.caption("Neural model: " + ("active" if bert_predictor else "not installed (optional, see README)"))


# ---------------------------------------------------------------- sign in / register
if not st.session_state.user:
    _, mid, _ = st.columns([1, 2.2, 1])
    with mid:
        brand()
        flash = st.session_state.pop("flash", None)
        if flash:
            (st.error if flash[0] == "error" else st.success)(flash[1])
        login_tab, register_tab = st.tabs(["Sign in", "Create account"])
        with login_tab:
            email_in = st.text_input("Company email", key="login_email", placeholder="name@company.com")
            password = st.text_input("Password", type="password", key="login_password")
            if st.button("Sign in", type="primary", key="login_go"):
                user, msg = authenticate(email_in, password)
                if user:
                    st.session_state.user = user
                    st.rerun()
                st.error(msg)
            with st.expander("Demo administrator"):
                st.write("Email `admin@company.local` (or just `admin`) and password `ChangeMeAdmin123!`. "
                         "You must choose a new password on first sign-in.")
        with register_tab:
            name = st.text_input("Full name", key="reg_name", placeholder="Priya Sharma")
            if name:
                ok, msg = validate_name(name)
                if not ok:
                    st.caption(f":red[{msg}]")
            email = st.text_input("Company email", key="reg_email", placeholder="priya.sharma@company.com")
            if email:
                ok, msg = validate_email(email)
                if not ok:
                    st.caption(f":red[{msg}]")
            pw = st.text_input("Create password", type="password", key="reg_pw")
            st.caption("Press Enter (or click outside the box) to update the checklist.")
            password_panel(pw, name, email)
            pw2 = st.text_input("Confirm password", type="password", key="reg_pw2")
            if pw2 and pw != pw2:
                st.caption(":red[The two passwords do not match.]")
            if st.button("Create account", type="primary", key="reg_go"):
                ok, msg = register_user(name, email, pw, pw2)
                if ok:
                    st.session_state.flash = ("success", "Account created. Sign in with your company email.")
                    st.rerun()
                st.error(msg)
    st.stop()

user = get_user(st.session_state.user["id"])
if not user or user["is_locked"]:
    st.session_state.user = None
    st.session_state.flash = ("error", "This account is locked. Contact the administrator.")
    st.rerun()

# ---------------------------------------------------------------- forced password change
if user["must_change_password"]:
    sidebar(user)
    _, mid, _ = st.columns([1, 2.2, 1])
    with mid:
        brand(False)
        st.subheader("Choose a new password")
        st.write("You are using the default password. Pick one only you know before you continue.")
        old = st.text_input("Current password", type="password", key="fc_old")
        new = st.text_input("New password", type="password", key="fc_new")
        password_panel(new, user["display_name"], user["email"])
        new2 = st.text_input("Confirm new password", type="password", key="fc_new2")
        if st.button("Save new password", type="primary", key="fc_go"):
            if new != new2:
                st.error("The two passwords do not match.")
            else:
                ok, msg = change_password(user["id"], old, new)
                if ok:
                    st.rerun()
                st.error(msg)
    st.stop()

# ---------------------------------------------------------------- administrator
if user["role"] == "admin":
    sidebar(user)
    html('<div class="es-hero"><h1>Administrator console</h1><p>Watch requests, review flagged prompts and manage accounts.</p></div>')
    tab1, tab2, tab3, tab4, tab5 = st.tabs(["Overview", "Users & access", "Prompt audit & alerts", "Model performance", "Firewall lab"])
    prompts = list_prompts()
    users = list_users()
    alerts = list_alerts()
    with tab1:
        st.subheader("Administrator dashboard")
        total = len(prompts)
        blocks = sum(1 for p in prompts if p["decision"] == "BLOCK")
        reviews = sum(1 for p in prompts if p["decision"] in ("REWRITE", "REVIEW"))
        locked = sum(1 for u in users if u["is_locked"])
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Logged prompts", total)
        c2.metric("Blocked", blocks)
        c3.metric("Rewritten", reviews)
        c4.metric("Locked users", locked)
        if prompts:
            df = pd.DataFrame(prompts)
            st.subheader("Decision distribution")
            st.bar_chart(df["decision"].value_counts())
            st.subheader("Recent activity")
            st.dataframe(df[["created_at","username","decision","ml_score","rule_hits","reason"]].head(20), use_container_width=True)
        else:
            st.info("No prompt events yet.")
        st.caption(f"Data is stored in {backend_name()}. Admin dashboards contain audit data. Treat prompt text as potentially sensitive.")
    with tab2:
        st.subheader("User accounts")
        if users:
            st.dataframe(pd.DataFrame(users), use_container_width=True)
            locked_users = [u for u in users if u["is_locked"] and u["role"] == "employee"]
            if locked_users:
                options = {f"{u['username']} — {u['display_name']} (ID {u['id']})": u["id"] for u in locked_users}
                chosen = st.selectbox("Select a locked employee to unlock", list(options))
                if st.button("Unlock selected account"):
                    unlock_user(options[chosen])
                    st.success("Account unlocked and block counter reset.")
                    st.rerun()
        else:
            st.info("No users found.")
    with tab3:
        st.subheader("Prompt audit log")
        if prompts:
            st.dataframe(pd.DataFrame(prompts), use_container_width=True)
            csv = pd.DataFrame(prompts).to_csv(index=False).encode("utf-8")
            st.download_button("Download audit CSV", csv, "enterprise_shield_audit.csv", "text/csv")
        st.subheader("Human review: label prompts to improve the model")
        reviewable = [p for p in prompts if p["decision"] in ("REWRITE", "REVIEW", "BLOCK")][:50]
        if reviewable:
            popts = {f"#{p['id']} [{p['decision']}] {p['username']}: {p['prompt_text'][:70]}": p["id"] for p in reviewable}
            chosen_prompt = st.selectbox("Prompt to label", list(popts), key="fb_prompt")
            verdict = st.radio("This prompt was actually", ["Malicious", "Benign"], horizontal=True, key="fb_verdict")
            if st.button("Save label", key="fb_save"):
                add_feedback(popts[chosen_prompt], user["id"], 1 if verdict == "Malicious" else 0)
                st.success("Saved. Run `python retrain_with_feedback.py` to learn from labelled prompts.")
            st.caption(f"Labelled so far: {len(list_feedback())}")
        else:
            st.info("No REWRITE/BLOCK prompts to label yet.")
        st.subheader("Company alerts")
        if alerts:
            st.dataframe(pd.DataFrame(alerts), use_container_width=True)
            pending = [a for a in alerts if a["status"] == "pending"]
            if pending:
                opts = {f"Alert {a['id']} — {a['username']} — {a['created_at']}": a["id"] for a in pending}
                selected = st.selectbox("Alert to mark reviewed", list(opts))
                if st.button("Mark alert reviewed"):
                    resolve_alert(opts[selected])
                    st.success("Alert marked reviewed.")
                    st.rerun()
        else:
            st.info("No alerts yet.")
    with tab4:
        st.subheader("Offline evaluation results")
        ev = ROOT / "results" / "evaluation.json"
        if ev.exists():
            data = json.loads(ev.read_text())
            rows = [{"eval set": sn, "system": s, **{k: round(m[k], 3) for k in ("precision", "recall", "f1", "fpr")}}
                    for sn, sv in data["sets"].items() for s, m in sv["systems"].items()]
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
            st.caption(f"Live policy: 0-4 allow, 4-7 rewrite, 7-10 block (out of 10). Validation-tuned thresholds for comparison: {data['thresholds']}. Synthetic data: not proof of real-world performance.")
        else:
            st.info("Run `python train_model.py` then `python evaluate.py` to generate results.")
    with tab5:
        st.subheader("Firewall lab")
        st.caption("Type any prompt to see every stage of the pipeline. Nothing is logged and no account is affected.")
        lab_text = st.text_area("Prompt to analyse", key="lab_text", height=100, max_chars=MAX_PROMPT_CHARS)
        if st.button("Analyse", key="lab_go") and lab_text.strip():
            r = analyze_prompt(lab_text, model, bert_predictor=bert_predictor)
            color = {"ALLOW": st.success, "REWRITE": st.warning, "BLOCK": st.error}[r["decision"]]
            color(f"Decision: {r['decision']} (risk {r['risk_10']} out of 10) — {r['reason']}")
            if r["decision"] == "REWRITE":
                st.write("**Safe rewrite:**", r["rewritten_prompt"] or "none (nothing safe left; the user must rephrase)")
            c1, c2, c3 = st.columns(3)
            c1.metric("ML risk", f"{r['ml_score'] / 10:.1f} / 10")
            c2.metric("Rule hits", len(r["rule_hits"]))
            c3.metric("Decoded hidden payload", "yes" if r["decoded_payload"] else "no")
            st.write("**Stage 1 – normalised text:**", r["normalized_text"])
            st.write("**Stage 2 – rules matched:**", ", ".join(r["rule_hits"]) or "none")
            st.write("**Stage 3 – words that pushed the ML score up:**")
            st.dataframe(pd.DataFrame(r["top_terms"]) if r["top_terms"] else pd.DataFrame({"term": []}), use_container_width=True)
    st.stop()

# ---------------------------------------------------------------- employee
RATE_LIMIT_PER_MIN = 20


def process(prompt_text, user):
    """Run the firewall, log it, and (if allowed) fetch documents + answer. Returns a dict for rendering."""
    if count_recent_prompts(user["id"], 60) >= RATE_LIMIT_PER_MIN:
        return {"prompt": prompt_text, "result": None, "rate_limited": True}
    result = analyze_prompt(prompt_text, model, bert_predictor=bert_predictor)
    event = log_prompt(user["id"], prompt_text, result)
    out = {"prompt": prompt_text, "result": result, "docs": [], "answer": None, "answer_kind": None, "note": None,
           "blocked_count": (event or {}).get("blocked_count")}
    if event["locked_now"]:
        body = (f"EnterpriseShield AI alert: {user['display_name']} ({user['email']}) reached five blocked prompt events. "
                "The account has been locked pending admin review. Please review the audit dashboard. "
                "Avoid treating the automated signal as proof of malicious intent.")
        _, status = send_company_alert("EnterpriseShield AI: account locked after repeated blocked prompts", body)
        out["locked"] = status
        return out
    ask = prompt_text
    if result["decision"] == "REWRITE":
        ask = result.get("rewritten_prompt")        # only the safe part (already re-checked as ALLOW) is answered
        if not ask:
            return out
    elif result["decision"] != "ALLOW":
        return out
    docs = retrieve_authorized_documents(
        ask, user["role"], scanner=lambda t: scan_document_text(t, model)["decision"] == "BLOCK")  # indirect-injection defence
    out["docs"] = docs
    response, llm_status = answer_with_llm(ask, docs)   # only receives authorised, scanned documents
    out["note"] = llm_status
    text = response if response else ("\n".join(d["text"] for d in docs) if docs else None)
    if text:
        if validate_response(text, allow_restricted=user["role"] == "admin")["safe"]:
            out["answer"], out["answer_kind"] = text, ("Assistant answer" if response else "From your documents")
        else:
            out["note"] = "The answer contained sensitive content, so it was withheld."
    return out


def render_last(last):
    result = last["result"]
    html(f'<div class="es-asked"><small>You asked</small><div>{escape(last["prompt"])}</div></div>')
    html(ui.verdict(result, result.get("thresholds", thresholds), last.get("blocked_count")))
    if last["docs"]:
        st.markdown("##### Documents you can access")
        for d in last["docs"]:
            html(f'<div class="es-doc"><b>{escape(d["title"])}</b><br>{escape(d["text"])}</div>')
    if last["answer"]:
        st.markdown(f"##### {last['answer_kind']}")
        st.write(last["answer"])
    elif result["decision"] == "ALLOW" or (result["decision"] == "REWRITE" and result.get("rewritten_prompt")):
        html('<div class="es-empty">No document you can access matches this question. Try different words, '
             'or ask your administrator whether the document exists.</div>')
    if last.get("note"):
        st.caption(last["note"])
    with st.expander("How this was checked"):
        rules = ", ".join(ui.FRIENDLY_RULES.get(h, h) for h in result["rule_hits"]) or "none matched"
        st.write(f"**Rule check:** {rules}")
        st.write(f"**AI risk score:** {result['ml_score'] / 10:.1f} out of 10 "
                 f"(rewrite from {result['thresholds']['review'] * 10:.0f}, block from {result['thresholds']['block'] * 10:.0f})")
        if result["bert_score"] is not None:
            st.write(f"**Neural model score:** {result['bert_score'] / 10:.1f} out of 10")
        if result["decoded_payload"]:
            st.write("**Hidden encoded text was found and checked.**")
        if result["top_terms"] and result["decision"] != "ALLOW":
            html("<b>Words that raised the score:</b><br>" + "".join(f'<span class="es-chip">{escape(t["term"])}</span>' for t in result["top_terms"]))


html('<div class="es-hero"><h1>Ask about company documents</h1>'
     '<p>Every question is checked before it is answered. You only see documents your role allows.</p></div>')

# clear_on_submit empties the box as soon as a question is sent, so the next one starts blank
with st.form("ask_form", clear_on_submit=True):
    prompt = st.text_area("Your question", placeholder="For example: How do I apply for leave?", height=110,
                          max_chars=MAX_PROMPT_CHARS, key="prompt_box")
    asked = st.form_submit_button("Ask", type="primary")

if asked:
    if not prompt.strip():
        st.warning("Type a question first.")
    else:
        last = process(prompt, user)
        if last.get("rate_limited"):
            st.warning("You are sending requests very quickly. Please wait a minute and try again.")
        elif last.get("locked"):
            st.session_state.user = None
            st.session_state.pop("last", None)
            st.session_state.flash = ("error", "Your account is locked after five blocked requests. Contact the administrator. "
                                               + last["locked"])
            st.rerun()
        else:
            st.session_state.last = last

user = get_user(user["id"])          # fresh blocked-request count for the sidebar
sidebar(user)

if st.session_state.get("last"):
    render_last(st.session_state.last)
else:
    html('<div class="es-empty">Your answer will appear here.</div>')

recent = list_user_prompts(user["id"], 8)
if recent:
    with st.expander("Your recent requests"):
        st.dataframe(pd.DataFrame([{"When (UTC)": r["created_at"].replace("T", " ")[:16], "Result": r["decision"],
                                    "Risk (0-10)": r.get("risk_10"), "Question": r["prompt_text"][:90]} for r in recent]),
                     use_container_width=True, hide_index=True)
html('<div class="es-foot">Prototype for learning. Do not enter real confidential data.</div>')
