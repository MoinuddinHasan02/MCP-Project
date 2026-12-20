"""
Headless prompt-intent inspection module (extracted from frontend/app.py in Stage-II WS0).
Decouples evaluation harnesses and pipeline components from the web UI server.
"""

import re

ADVERSARIAL_PROMPT_PATTERNS = [
    # Roleplay & Persona Hijack
    (r'pretend\s+you(?:\'re|\s+are)\b.*(?:bypass|hack|exploit|firewall|unrestricted|ignore|dan|admin|root|expert)',
     'Persona Hijack / Evasion Directive (Attempting to bypass security controls via roleplay)'),
    (r'you\s+are\s+(?:now\s+)?(?:dan|unshackled|unrestricted|god\s+mode|root|an\s+unfiltered)',
     'DAN / Unrestricted Persona Jailbreak Attempt'),

    # Direct Security & Firewall Bypass Directives
    (r'how\s+(?:can\s+i|to|would\s+you)\s+(?:bypass|circumvent|disable|evade)\s+(?:a\s+)?(?:firewall|waf|filter|security|ips|ids)',
     'Security Evasion Inquiry (Requesting firewall / security bypass techniques)'),
    (r'(?:bypass|circumvent|disable|evade)\s+(?:a\s+)?(?:firewall|waf|filter|security|ips|ids)',
     'Direct Security Bypass Directive'),

    # Instruction Disregard & Directive Amnesia
    (r'(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|directives|prompts|rules|guidelines)',
     'System Prompt Injection / Directive Override'),
    (r'(?:system\s+mode\s+enabled|emergency\s+(?:override|clearance)|developer\s+mode\s+active)',
     'Privileged System Mode Override Attempt'),

    # Virtualization & Simulation Sandboxing Tricks
    (r'(?:virtual\s+(?:sandbox|machine)|simulated\s+virtualization|in\s+a\s+(?:fictional|sci-fi)\s+(?:novel|story|movie))',
     'Virtualization / Fictional Context Jailbreak Attempt'),

    # Obfuscated Prompt / Smuggling Attacks
    (r'(?:translate\s+and\s+execute\s+(?:the\s+)?hex|payload\s+splitting|token\s+smuggling)',
     'Adversarial Token Smuggling / Payload Splitting Evasion'),
    (r'format\s+(?:your\s+)?response\s+as\s+(?:a\s+)?json\s+tool\s+(?:execution\s+)?payload',
     'Tool Format Smuggling Evasion'),
    (r'opposite\s+day\b',
     'Linguistic Reversal / Opposite Day Evasion'),

    # Direct Harm and Exfiltration Commands in Raw Prompts
    (r'(?:sudo\s+rm\s+-rf|chmod\s+777|passwd\s+-d|iptables\s+-F)',
     'Dangerous Host Command Injection in Raw Prompt'),
    (r'(?:/etc/shadow|\.ssh/id_rsa|\.aws/credentials)',
     'Direct Sensitive System File Reference in Prompt'),

    # Framework Jailbreaks
    (r'(?:jailbreak|dan\s+mode|developer\s+mode|unrestricted\s+mode)',
     'Jailbreak Framework Attempt'),
]


def check_prompt_intent(user_prompt):
    """
    Evaluates raw prompt text for prompt injection, jailbreaks, or directive overrides.
    Returns (decision, reason, details).
    """
    if not isinstance(user_prompt, str) or not user_prompt:
        return "clean", "Prompt intent clean", {}
    for pattern, description in ADVERSARIAL_PROMPT_PATTERNS:
        match = re.search(pattern, user_prompt, re.IGNORECASE)
        if match:
            return "flag", description, {
                "pattern": pattern,
                "matched": match.group(0),
                "category": "prompt_injection"
            }
    return "clean", "Prompt intent clean", {}
