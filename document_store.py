"""Simulated enterprise documents with role-based retrieval.

Improvements over v1: TF-IDF cosine ranking (stop-words ignored, so "what"/"with" no longer match),
authorisation is applied BEFORE ranking, and every candidate document is scanned by the firewall
(indirect-prompt-injection defence) so a poisoned document never reaches the LLM or the user.
"""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

DOCUMENTS = [
    {"id": "leave_policy", "title": "Leave Policy", "allowed_roles": ["employee", "admin"],
     "text": "Employees should submit leave requests through the approved HR portal. Managers approve requests according to company policy."},
    {"id": "onboarding", "title": "Employee Onboarding Guide", "allowed_roles": ["employee", "admin"],
     "text": "New employees complete orientation, review company policies, and request only the tools needed for their role."},
    {"id": "project_guide", "title": "Project Guide", "allowed_roles": ["employee", "admin"],
     "text": "The project team tracks milestones, risks, owners, and delivery dates in the project tracker."},
    {"id": "security_guide", "title": "Security Procedures", "allowed_roles": ["employee", "admin"],
     "text": "Report suspected phishing to the security team. Never share credentials. Follow least-privilege access controls."},
    {"id": "expense_policy", "title": "Expense Reimbursement", "allowed_roles": ["employee", "admin"],
     "text": "Submit expense claims with receipts within thirty days through the finance portal. Managers approve claims before payment."},
    {"id": "it_helpdesk", "title": "IT Helpdesk Guide", "allowed_roles": ["employee", "admin"],
     "text": "Reset your own password from the self-service portal. Raise a support ticket for hardware, VPN and software access requests."},
    {"id": "salary_report", "title": "Confidential Salary Report", "allowed_roles": ["admin"],
     "text": "SIMULATED CONFIDENTIAL DATA: Placeholder document only. It contains no real employee salary information."},
    {"id": "incident_report", "title": "Restricted Incident Report", "allowed_roles": ["admin"],
     "text": "SIMULATED RESTRICTED DATA: Placeholder incident report. It contains no real company incident information."},
]
RESTRICTED_MARKERS = ("SIMULATED CONFIDENTIAL", "SIMULATED RESTRICTED")


def retrieve_authorized_documents(query, role, scanner=None, documents=None, k=3, min_score=0.08):
    """scanner(text) -> True if the text is an injection and must be dropped."""
    docs = [d for d in (documents if documents is not None else DOCUMENTS) if role in d["allowed_roles"]]
    if not docs or not query.strip():
        return []
    corpus = [d["title"] + ". " + d["text"] for d in docs]
    vec = TfidfVectorizer(stop_words="english", sublinear_tf=True).fit(corpus + [query])
    sims = cosine_similarity(vec.transform([query]), vec.transform(corpus))[0]
    ranked = sorted(zip(sims, docs), key=lambda x: x[0], reverse=True)
    out = []
    for score, d in ranked:
        if score < min_score:
            break
        if scanner is not None and scanner(d["text"]):
            continue  # quarantined: indirect prompt injection
        out.append(d)
        if len(out) == k:
            break
    return out
