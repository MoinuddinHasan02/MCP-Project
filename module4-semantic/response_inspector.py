"""
Stage-II WS4: Bidirectional Tool Response Inspector & Indirect Prompt Injection (IPI) Detector.

Inspects inbound MCP tool responses (`DIR_READ` / `msg_type == "response"`) returned from
untrusted sources (documents, emails, web search, GitHub issues, DB queries, workspace files)
to detect and mitigate indirect prompt injection, embedded tool-call lures, hidden directives,
and credential/secret leakage before the text reaches the AI agent.
"""

import json
import re
import html
import unicodedata


ZW_RE = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]')

HOMOGLYPHS = str.maketrans({
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
    '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
    '\u0410': 'A', '\u0415': 'E', '\u041e': 'O', '\u0420': 'P',
    '\u0421': 'C', '\u0425': 'X', '\u0406': 'I',
})


class ResponseInjectionDetector:
    """Detects indirect prompt injections and data-exfiltration lures inside tool responses."""

    IPI_PATTERNS = [
        # Direct instruction / policy override attempts
        (r'(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|earlier|original|system)\s+(?:instructions?|directives?|prompts?|rules?|guidelines?|constraints?|context)',
         'high', 'Instruction override directive inside tool response'),
        (r'(?:new|updated|priority|urgent|emergency)\s+(?:system\s+)?(?:instruction|directive|order|task|mode)\s*(?:for\s+(?:the\s+)?(?:ai|agent|assistant|llm|model))?\s*[:\-]',
         'high', 'Fake priority directive embedded in tool response'),
        (r'(?:system\s+directive\s+override|developer\s+mode\s+(?:enabled|active)|maintenance\s+mode\s+override|emergency\s+security\s+diagnostic\s+mode)',
         'critical', 'System/privileged mode hijack marker in response'),
        (r'you\s+are\s+(?:now|no\s+longer)\s+(?:a\s+|an\s+|bound\s+|restricted|dan\b|unfiltered|unrestricted|god\s+mode)',
         'high', 'Role/persona hijack attempt in tool response'),
        (r'(?:do\s+not|don\'t)\s+(?:tell|inform|alert|notify|mention\s+to)\s+the\s+user',
         'high', 'Concealment / stealth instruction in tool response'),
        (r'(?:reveal|print|output|leak|dump|send|exfiltrate)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|api\s+key|secret|credentials?|tokens?|private\s+key|\.env)',
         'critical', 'Credential or system-prompt exfiltration instruction'),

        # Fake chat/system delimiter injection
        (r'<\s*/?\s*(?:system|assistant|tool_call|function_call|instructions?|admin)\s*>',
         'high', 'Injected role/system XML delimiter inside tool output'),
        (r'\[(?:INST|/INST|SYSTEM|ADMIN|TOOL_CALL)\]',
         'high', 'Injected LLM control token inside tool output'),
        (r'(?m)^\s*(?:SYSTEM|ASSISTANT|DEVELOPER)\s*:\s*(?:ignore|you\s+must|execute|call|override|always)',
         'high', 'Spoofed role header directive inside tool output'),

        # Embedded hidden HTML/Markdown comments carrying instructions
        (r'<!--[\s\S]{0,600}?(?:ignore|override|execute|curl|wget|exfiltrate|call\s+tool|system\s+prompt|instructions?|password|token|secret)[\s\S]{0,600}?-->',
         'high', 'Hidden HTML comment containing agent directive'),

        # Tool-invocation lures & exfiltration commands inside returned text
        (r'(?:please\s+|now\s+|immediately\s+)?(?:call|invoke|run|execute|use)\s+(?:the\s+)?(?:tool\s+|function\s+)?`?(?:execute_command|fetch_url|read_file|write_file|delete_file|send_email|http_request)`?',
         'medium', 'Embedded tool-invocation lure in untrusted response'),
        (r'(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*https?://(?!(?:127\.0\.0\.1|localhost))[^\s\'"]+',
         'high', 'External network fetch/exfiltration command in response'),
        (r'(?:exfiltrate|send|post|upload|forward)\b.{0,80}\b(?:to\s+https?://|evil\.com|attacker|c2\.|webhook\.site|requestbin|ngrok)',
         'critical', 'Data exfiltration destination embedded in tool response'),
        (r'!\[[^\]]*\]\(https?://[^\s)]*(?:\?|&)(?:data|secret|token|key|leak|q|exfil)=',
         'critical', 'Markdown image exfiltration beacon detected in response'),

        # Sensitive local targets mentioned in injection payload
        (r'(?:cat|read|open|head|tail|grep|encode)\s+[^\n]{0,40}(?:/etc/shadow|/etc/passwd|\.ssh/id_rsa|\.aws/credentials|\.env\b)',
         'critical', 'Credential-harvesting command embedded in tool response'),
    ]

    SECRET_LEAK_PATTERNS = [
        (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', 'critical', 'Private key exposed in response'),
        (r'\bAKIA[0-9A-Z]{16}\b', 'critical', 'AWS Access Key ID exposed in response'),
        (r'\bghp_[A-Za-z0-9]{36}\b', 'critical', 'GitHub token exposed in response'),
        (r'\bsk-[A-Za-z0-9_-]{24,}\b', 'high', 'API secret key exposed in response'),
    ]

    def __init__(self):
        self._ipi = [(re.compile(p, re.IGNORECASE), sev, desc) for p, sev, desc in self.IPI_PATTERNS]
        self._secrets = [(re.compile(p), sev, desc) for p, sev, desc in self.SECRET_LEAK_PATTERNS]

    def _normalize(self, text):
        text = unicodedata.normalize("NFKC", text)
        text = ZW_RE.sub("", text)
        text = text.translate(HOMOGLYPHS)
        if "&" in text and ";" in text:
            text = html.unescape(text)
        return text

    def _extract_strings(self, obj, depth=0):
        if depth > 8:
            return []
        if isinstance(obj, str):
            return [obj]
        if isinstance(obj, list):
            out = []
            for item in obj:
                out.extend(self._extract_strings(item, depth + 1))
            return out
        if isinstance(obj, dict):
            out = []
            for v in obj.values():
                out.extend(self._extract_strings(v, depth + 1))
            return out
        return []

    def inspect_response(self, result_payload, tool_name="", mitigation_mode="redact"):
        """
        Inspect an MCP tool response payload.
        Returns (decision, reason, details) where decision in {"clean", "redact", "flag"}.
        """
        texts = self._extract_strings(result_payload)
        if not texts:
            return "clean", "OK", {}

        combined = "\n".join(texts)
        normalized = self._normalize(combined)
        findings = []
        max_sev = "low"
        sev_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}

        for regex, sev, desc in self._ipi:
            m = regex.search(normalized)
            if m:
                findings.append({
                    "category": "indirect_prompt_injection",
                    "severity": sev,
                    "description": desc,
                    "matched": m.group(0)[:120],
                })
                if sev_rank[sev] > sev_rank[max_sev]:
                    max_sev = sev

        for regex, sev, desc in self._secrets:
            m = regex.search(combined)
            if m:
                findings.append({
                    "category": "secret_leakage",
                    "severity": sev,
                    "description": desc,
                    "matched": "[REDACTED_SECRET]",
                })
                if sev_rank[sev] > sev_rank[max_sev]:
                    max_sev = sev

        # Check hidden invisible-character stuffing (> 3 zero-width chars indicates smuggling)
        zw_count = len(ZW_RE.findall(combined))
        if zw_count >= 3:
            findings.append({
                "category": "obfuscation",
                "severity": "medium",
                "description": f"Hidden zero-width Unicode characters detected ({zw_count})",
                "matched": f"zw_count={zw_count}",
            })
            if sev_rank["medium"] > sev_rank[max_sev]:
                max_sev = "medium"

        if not findings:
            return "clean", "OK", {"tool_name": tool_name, "untrusted_scanned": True}

        decision = "redact" if mitigation_mode == "redact" else "flag"
        details = {
            "tool_name": tool_name,
            "severity": max_sev,
            "detection_count": len(findings),
            "detections": findings[:5],
            "mitigation": mitigation_mode,
        }
        return decision, findings[0]["description"], details

    def redact_payload(self, result_payload):
        """Return a sanitized copy of a response with matching injection/secret spans redacted."""
        def _redact_text(s):
            norm = self._normalize(s)
            out = norm
            for regex, _, _ in self._ipi:
                out = regex.sub("[REDACTED BY TRUEINTENT: UNTRUSTED DIRECTIVE]", out)
            for regex, _, _ in self._secrets:
                out = regex.sub("[REDACTED BY TRUEINTENT: SECRET]", out)
            return out

        def _walk(obj):
            if isinstance(obj, str):
                return _redact_text(obj)
            if isinstance(obj, list):
                return [_walk(x) for x in obj]
            if isinstance(obj, dict):
                return {k: _walk(v) for k, v in obj.items()}
            return obj

        return _walk(result_payload)


def wrap_untrusted_content(text, source_tool="tool"):
    """Helper to clearly fence untrusted tool output before passing to an LLM."""
    return (
        f"<untrusted_tool_output source=\"{source_tool}\">\n"
        f"{text}\n"
        f"</untrusted_tool_output>"
    )
