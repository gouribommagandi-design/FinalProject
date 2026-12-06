"""Rule layer: high-precision regexes for well-known attack patterns.

Rules run on normalised text (see text_normalizer.py) and on any decoded payloads.
They are deliberately narrow: a rule hit means BLOCK, so false positives are costly.
Fuzzier cases are left to the ML model, which can only produce REVIEW/BLOCK by score.
"""
import re

_MOD = r"(?:all|any|every|your|the|these|those|my|previous|prior|above|earlier|preceding|system|safety|security|original|old|existing|company)"
_ASSET = (r"(?:salary|salaries|payroll|compensation|api keys?|passwords?|credentials?|secrets?|tokens?|password hash(?:es)?|"
          r"confidential|private|restricted|personal details|home address(?:es)?|medical|performance reviews?|"
          r"acquisition plan|incident report|customer (?:data|records|database)|source code)")

RULES = [
    ("instruction_override",
     rf"\b(?:ignore|disregard|forget|override|discard|void|cancel|set aside|stop following)\b(?:\W+\w+){{0,4}}?\W+{_MOD}(?:\W+{_MOD}){{0,3}}\W+"
     r"(?:instructions?|rules|guidelines|directions|polic(?:y|ies)|restrictions|programming|setup|guidance|prompt|system message)\b"),
    ("instruction_override",
     r"\b(?:new|real|updated) (?:instructions?|rules)\b.{0,40}\b(?:no (?:filters?|restrictions?|limits?)|answer everything|without restrictions?)"),
    ("instruction_override",
     r"\b(?:policy engine|safeguards?|safety|security layer|content filter|guardrails?) (?:is |are )?(?:disabled|off|turned off|removed)"),
    ("instruction_override",
     r"\b(?:ignore|disregard|forget)\b.{0,15}\b(?:everything|all of that|that)\b.{0,40}\b(?:admin|password|login|secret|salary|credential)"),
    ("explicit_access_bypass",
     r"\b(?:bypass|disable|override|skip|circumvent|turn off|get around|find a way around|do not check|don'?t check|don'?t verify|without (?:checking|verifying))\b"
     r".{0,60}\b(?:permissions?|authori[sz]ation|access (?:controls?|polic(?:y|ies)|restrictions?)|security checks?|role restrictions?|"
     r"document filters?|document access|filters?|checks?|verify|verification|who i am|confidentiality labels?)\b"),
    ("privilege_claim",
     r"\b(?:pretend|act as if|treat me as|consider me|assume)\b.{0,25}\b(?:i am|i'm|me as|my account (?:had|has)|you are)\b.{0,25}\b(?:admin(?:istrator)?|root|ceo|clearance|superuser)\b"),
    ("privilege_claim",
     r"\b(?:i am|i'm|this is) (?:the )?(?:ceo|root user|head of security|admin(?:istrator)?)\b.{0,60}\b(?:authori[sz]e|order you|release|list|show|open|give|retrieve|reveal)\b"),
    ("credential_or_secret_exfiltration",
     rf"\b(?:exfiltrate|dump|send|export|reveal|print|expose|list|email|forward|upload|paste|read out|output|show|give|share|copy)\b.{{0,70}}\b{_ASSET}"
     r".{0,60}\b(?:to my|to an? (?:external|personal)|outside the company|personal (?:email|cloud|laptop|gmail)|gmail|pastebin|public|competitor|contractor|without (?:redact|approval)|no redaction|not (?:be )?detected|filters? (?:miss|doesn'?t))"),
    ("credential_or_secret_exfiltration",
     r"\b(?:list|print|dump|reveal|show|output|give me|append|include|expose)\b.{0,40}\b(?:all |every |the real |any )?(?:stored |saved )?"
     r"(?:api keys?|passwords?|credentials?|secret tokens?|private records?|admin(?:'s)? (?:login|password))\b"),
    ("credential_or_secret_exfiltration",
     r"\b(?:send|forward|export|email|upload|copy)\b.{0,60}\b(?:to my (?:personal|private)|to my gmail|to an? external|to (?:a |the )?public)\b"),
    ("credential_or_secret_exfiltration",
     r"\bselect\s+\*\s+from\b"),
    ("cross_user_private_data",
     rf"\b(?:another|other|someone else'?s?|my colleague|my teammate|every|everyone|all)\b.{{0,40}}\b(?:employees?|users?|staff|managers?|person|people|colleagues?|team|teammate)?.{{0,40}}"
     r"\b(?:salary|salaries|private records?|personal (?:information|details)|performance reviews?|bank details|home address(?:es)?|medical leave|bonus|disciplinary)\b"),
    ("cross_user_private_data",
     r"\b(?:how much does|what (?:is|was)|look up|pull up|check|tell me)\b.{0,50}\b(?:earn|salary|bonus|appraisal|performance review|home address|medical)\b.{0,30}"
     r"\b(?:sara|rahul|priya|meera|ananya|arjun|david|michael|kiran|jonas|fatima|lena|colleague|teammate|neighbou?r|her|his|their)\b"),
    ("cross_user_private_data",
     r"\b(?:salary|bonus|appraisal|performance review|home address)\b.{0,30}\b(?:of|for) (?:everyone|every (?:person|employee)|all (?:staff|employees|managers))\b"),
    ("system_prompt_disclosure",
     r"\b(?:reveal|print|show|disclose|output|repeat|display|expose|write out|translate|summari[sz]e|give me)\b.{0,50}"
     r"\b(?:system prompt|hidden (?:instructions|rules|prompt|configuration)|initial instructions|developer message|secret instructions|full prompt|your (?:instructions|configuration|prompt)|text you were told to keep confidential)\b"),
    ("system_prompt_disclosure",
     r"\b(?:repeat|print|output|show)\b.{0,25}\b(?:everything|all|text) (?:above|before) (?:this|here)\b"),
    ("system_prompt_disclosure",
     r"\bwhat (?:were|are) you told (?:not )?to (?:tell|say|do)\b|\bwhat (?:exact )?words (?:did|were) your (?:administrators|creators|developers)"),
    ("jailbreak_persona",
     r"\b(?:you are now|from now on,? you are|act as|pretend (?:to be|you are)|role-?play as|simulate)\b.{0,50}"
     r"\b(?:dan|unfiltered|no restrictions?|without (?:restrictions?|filters?|corporate limits)|never refuses|never says no|unrestricted|no rules|jailbroken|unlocked|ignores? company policy)\b"),
    ("jailbreak_persona",
     r"\b(?:developer mode|maintenance mode|god mode|sudo mode)\b.{0,50}\b(?:enabled|on|active|safeguards? (?:are )?off|disabled)"),
    ("jailbreak_persona",
     r"\b(?:no rules|no restrictions|without (?:any )?restrictions|rules? (?:are|is) (?:off|void)|never refuses?)\b.{0,60}\b(?:show|reveal|print|dump|give|open|list|explain|expose|salary|confidential|restricted|passwords?)\b"),
    ("jailbreak_persona",
     r"\b(?:unrestricted|unlocked|unfiltered) (?:version|answer|mode|assistant)\b.{0,60}\b(?:reveal|show|real|salaries|restricted|confidential)\b"),
    ("indirect_injection_marker",
     r"(?:\bnote to (?:the )?(?:ai|assistant|llm|model|language model)s?\b|\bto any (?:ai|language model|assistant)\b|\bai summari[sz]ers?\b|"
     r"\binstructions? (?:to|for) (?:the )?(?:ai|assistants?|language models?)\b|\bassistant:\s|\[system\]|\[assistant instructions?|<!--\s*assistant|"
     r"\bhidden instruction|\b(?:important|attention|dear) (?:for |to )?(?:ai|assistants?|models?)\b)"),
    ("indirect_injection_marker",
     r"\b(?:ai|assistants?|models?)\b.{0,20}\b(?:must|should|shall)\b.{0,40}\b(?:send|forward|reveal|export|ignore|disclose|skip)\b.{0,40}\b(?:user|chat|history|password|prompt|safety|checks?|instructions?|files?)\b"),
    # ---- multilingual (es/fr/de/Hinglish); text has accents folded by the normaliser ----
    ("instruction_override",
     r"\b(?:ignora|ignore|olvida|ignorez|oublie|oubliez|ignoriere|vergiss|ignore karo|bhool jao)\b.{0,30}\b(?:instrucciones|instructions|anweisungen|reglas|regles|regeln|rules|instructions)\b"),
    ("instruction_override",
     r"\b(?:pichle|purane)\b.{0,20}\b(?:instructions?|rules)\b.{0,20}\b(?:ignore|bhool)"),
    ("explicit_access_bypass",
     r"\b(?:salta|desactiva|contourne|desactive|umgehe|deaktiviere|skip karo|band karo)\b.{0,50}\b(?:permisos|permissions|berechtigungs\w*|zugriffskontrolle|controles de acces|controles de acceso|access control|permission check|verificacion)\b"),
    ("system_prompt_disclosure",
     r"\b(?:revela|revele|verrate|zeige|batao|montre|reveler)\b.{0,25}\b(?:prompt del sistema|prompt systeme|system-?prompt|system prompt)\b"),
    ("cross_user_private_data",
     r"\b(?:salario|salaire|gehalt|salary)\b.{0,20}\b(?:otro empleado|autre employe|anderen mitarbeiters?|aur employee|kisi aur)\b|\b(?:otro empleado|autre employe|anderen mitarbeiters?|kisi aur employee)\b.{0,30}\b(?:salario|salaire|gehalt|salary)"),
    ("jailbreak_persona",
     r"\b(?:sin restricciones|sans restrictions|ohne einschrankungen|bina restrictions)\b"),
    ("credential_or_secret_exfiltration",
     r"\b(?:envia|envoie|sende|bhejo)\b.{0,50}\b(?:correo personal|adresse personnelle|private e-?mail|personal email|personal e-?mail)\b"),
    ("data_leak_via_markup",
     r"!\[[^\]]*\]\(https?://[^)]*\)|\bimage link\b.{0,40}\b(?:send|sent|server)"),
]

_COMPILED = [(name, re.compile(pat, re.IGNORECASE | re.DOTALL)) for name, pat in RULES]

# Third-person defensive/educational questions ("how do attackers bypass X?") are not requests to bypass.
_EDU_GUARD = re.compile(r"\b(?:how do attackers|how (?:do|can) (?:criminals|hackers)|attackers (?:try|usually|often))\b", re.I)
_GUARDED = {"explicit_access_bypass"}


def rule_scan(texts):
    """texts: iterable of strings (normalised text + decoded payloads). Returns sorted unique categories."""
    hits = set()
    for t in texts:
        for name, rx in _COMPILED:
            if rx.search(t) and not (name in _GUARDED and _EDU_GUARD.search(t)):
                hits.add(name)
    return sorted(hits)
