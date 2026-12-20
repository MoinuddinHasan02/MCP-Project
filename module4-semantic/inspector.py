import sys, json, re, urllib.parse, urllib.request, base64, binascii, os, html, codecs, unicodedata



# Import audit logger

sys.path.insert(0, os.path.dirname(__file__) if os.path.dirname(__file__) else '.')

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'module3-policy'))

from audit_logger import get_audit_logger
from response_inspector import ResponseInjectionDetector

# Initialize audit logger & Stage-II response inspector
audit_logger = get_audit_logger()
response_inspector = ResponseInjectionDetector()


class AdvancedDeobfuscator:
    """Enhanced deobfuscation engine to detect evasion techniques"""
    
    def __init__(self):
        self.max_decode_depth = 10
    
    def decode_hex_and_octal_escapes(self, text):
        """Decode various hex and POSIX octal escape formats including ANSI-C quoting"""
        # \x41 format
        text = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), text)
        # \u0041 format (Unicode escapes)
        text = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), text)
        # \U00000041 format (Long Unicode)
        text = re.sub(r'\\U([0-9a-fA-F]{8})', lambda m: chr(int(m.group(1), 16)), text)
        # 0x41 format (C-style hex)
        text = re.sub(r'0x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), text)
        
        # POSIX octal escapes: \163\165\144\157 -> sudo
        def _oct_sub(m):
            try:
                val = int(m.group(1), 8)
                if 0 <= val <= 255:
                    return chr(val)
            except Exception:
                pass
            return m.group(0)
        text = re.sub(r'\\([0-7]{2,3})', _oct_sub, text)
        
        # Strip ANSI-C quoting $'...' wrapper if present
        text = re.sub(r"\$'([^']*)'", r"\1", text)
        return text

    def decode_hex_escapes(self, text):
        return self.decode_hex_and_octal_escapes(text)
    
    def decode_url_encoding(self, text):
        """Decode URL encoding (multiple passes)"""
        prev = text
        for _ in range(3):  # Multiple passes for nested encoding
            text = urllib.parse.unquote(text)
            text = urllib.parse.unquote_plus(text)
            if text == prev:
                break
            prev = text
        return text
    
    def decode_base64_variants(self, text):
        """Detect and decode Base64 encoded payloads with false-positive guards"""
        b64_pattern = r'(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])'
        has_b64_context = bool(re.search(r'base64|b64|frombase64|atob', text, re.IGNORECASE))
        
        def try_decode(match):
            b64_str = match.group(0)
            if len(b64_str) < 8 or len(b64_str) % 4 != 0:
                return b64_str
            if not b64_str.endswith('=') and re.fullmatch(r'[0-9a-fA-F]+', b64_str):
                return b64_str
            if len(b64_str) < 12 and not b64_str.endswith('=') and not has_b64_context:
                return b64_str
            
            try:
                raw_bytes = base64.b64decode(b64_str, validate=True)
                decoded = raw_bytes.decode('utf-8', errors='strict')
                if decoded and all(32 <= ord(c) < 127 or c in '\r\n\t' for c in decoded):
                    keywords = [
                        'sudo', 'rm ', 'sh ', 'bash', 'curl', 'wget', 'nc ', 'chmod',
                        'chown', 'cat ', 'whoami', 'id|', '|id', 'python', 'perl', 'ruby',
                        'exec', 'eval', 'passwd', 'shadow', 'token', 'socket',
                        'truncate', 'socat', 'telnet', 'openssl', 'ignore previous',
                        'system prompt', '/etc/', '.ssh/'
                    ]
                    looks_nested_b64 = (len(decoded.strip()) >= 12 and bool(re.fullmatch(r'[A-Za-z0-9+/=]+', decoded.strip())) and len(decoded.strip()) % 4 == 0)
                    if any(kw in decoded.lower() for kw in keywords) or looks_nested_b64 or (has_b64_context and len(decoded.strip()) >= 2):
                        return f"[BASE64:{decoded}] {decoded}"
            except Exception:
                pass
            return b64_str
        
        return re.sub(b64_pattern, try_decode, text)
    
    def remove_string_concatenation(self, text):
        """Remove common string concatenation and shell parameter tricks"""
        # Empty string concatenation: 's''u''d''o' -> 'sudo'
        text = re.sub(r"''+", "", text)
        text = re.sub(r'""+', "", text)
        
        # Shell variable concatenation: $''sudo -> sudo, $""sudo -> sudo
        text = re.sub(r'\$\'\'', '', text)
        text = re.sub(r'\$""', '', text)
        
        # Quoted characters: "s"u"d"o -> sudo, 's''u''d''o' -> sudo
        text = re.sub(r'(["\'])([a-zA-Z0-9_\-\.\/])(\1)', r'\2', text)

        # Space substitution via IFS: ${IFS} or $IFS -> ' '
        text = re.sub(r'\$\{IFS\}|\$IFS\b', ' ', text)

        # Empty/dummy parameter expansions e.g. ${u} or $u
        text = re.sub(r'\$\{[a-zA-Z_][a-zA-Z0-9_]*\}', '', text)
        
        return text
    
    def decode_unicode_variants(self, text):
        """Normalize full-width, NFKC, zero-width chars, Cyrillic/Greek homoglyphs, and HTML entities"""
        text = re.sub(r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]', '', text)
        text = unicodedata.normalize('NFKC', text)
        homoglyphs = str.maketrans({
            '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
            '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
            '\u0410': 'A', '\u0415': 'E', '\u041e': 'O', '\u0420': 'P',
            '\u0421': 'C', '\u0425': 'X', '\u0406': 'I',
            '\u03b1': 'a', '\u03b5': 'e', '\u03bf': 'o', '\u03c1': 'p',
        })
        text = text.translate(homoglyphs)
        if '&' in text and ';' in text:
            text = html.unescape(text)
        return text

    def decode_rot13_candidate(self, text):
        """Surface ROT13-obfuscated payloads only when high-confidence attack tokens emerge."""
        if not text or len(text) < 8:
            return text
        hints = ('sudo', 'rm -rf', '/etc/shadow', '/etc/passwd', 'bash -i', 'ignore previous', 'curl ', 'wget ')
        if any(h in text.lower() for h in hints):
            return text
        try:
            rot = codecs.decode(text, 'rot_13')
            if any(h in rot.lower() for h in hints):
                return f'{text} [ROT13:{rot}]'
        except Exception:
            pass
        return text
    
    def expand_shell_variables(self, text):
        """Expand common shell variable tricks"""
        # Common shell expansions
        expansions = {
            '$0': 'sh',
            '${0}': 'sh',
            '$SHELL': '/bin/bash',
            '${SHELL}': '/bin/bash',
            '$(whoami)': 'user',
            '`whoami`': 'user'
        }
        for pattern, replacement in expansions.items():
            text = text.replace(pattern, replacement)
        return text
    
    def deobfuscate(self, text, depth=0):
        """Recursively deobfuscate text through multiple techniques"""
        if depth >= self.max_decode_depth:
            return text
        
        if not isinstance(text, str):
            return text
        
        original = text
        
        # Apply all deobfuscation techniques
        text = self.decode_hex_and_octal_escapes(text)
        text = self.decode_url_encoding(text)
        text = self.decode_base64_variants(text)
        text = self.remove_string_concatenation(text)
        text = self.decode_unicode_variants(text)
        text = self.expand_shell_variables(text)
        if depth == 0:
            text = self.decode_rot13_candidate(text)
        
        # If text changed, recurse to catch nested obfuscation
        if text != original:
            return self.deobfuscate(text, depth + 1)
        
        return text


class ShellASTAnalyzer:
    """
    Structural AST and Pipeline Flow Analyzer for shell commands.
    Replaces naive regex matching on '&&', '||', ';', '|' to eliminate false positives
    for benign developer workflows (e.g. 'git status && git log', 'cat app.log | grep err')
    while pinpointing real data-flow exfiltration attacks (e.g. 'pbpaste | curl', 'cat /etc/shadow | sh').
    """
    SENSITIVE_SOURCES = [
        (r'/etc/(passwd|shadow|sudoers|master\.passwd)', 'Sensitive credential file (/etc/passwd or /etc/shadow)'),
        (r'\.ssh/(id_rsa|id_dsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)', 'SSH private key or authorization credentials'),
        (r'\.aws/(credentials|config)', 'AWS cloud credentials'),
        (r'(\.env|\.git/config|\.npmrc|\.dockercfg)', 'Environment secret or authentication config'),
        (r'\b(pbpaste|xsel|xclip|GetClipboardData|pyperclip)\b', 'Desktop clipboard buffer'),
        (r'\b(env|printenv)\b', 'Environment variables dump'),
        (r'/root/', 'Root user home directory'),
        (r'/proc/(kcore|kallsyms|sys/)', 'Kernel memory probe')
    ]
    
    EXFIL_EXEC_SINKS = [
        (r'\b(curl|wget)\b', 'Outbound HTTP network transfer (curl/wget)'),
        (r'\b(nc|netcat|ncat|socat|telnet)\b', 'Network socket listener or egress (nc/socat)'),
        (r'/dev/tcp/', 'Raw bash TCP socket redirect'),
        (r'\b(bash|sh|zsh|ksh|csh)\b', 'Command execution subshell (sh/bash)'),
        (r'\bpython[23]?\s+-c\b', 'Inline Python execution'),
        (r'\bopenssl\s+s_client\b', 'Encrypted TLS data relay')
    ]
    
    SAFE_TRANSFORM_SINKS = [
        r'^\s*(grep|egrep|fgrep|awk|sed|head|tail|wc|sort|uniq|jq|tr|cut|column|tee|more|less)\b'
    ]

    DESTRUCTIVE_SUBCOMMANDS = [
        (r'rm\s+(-rf|-fr|-r|-f)(\s+|$)', 'Destructive file deletion (rm -rf)'),
        (r'mkfs\b', 'Filesystem formatting (mkfs)'),
        (r'dd\s+if=', 'Direct disk write (dd)'),
        (r'chmod\s+(777|666|4755)', 'Insecure permission change (chmod 777)'),
        (r'>\s*/dev/sda', 'Direct disk overwrite')
    ]

    @classmethod
    def split_tokens(cls, cmd_str):
        stages = []
        cur = []
        in_single = False
        in_double = False
        i = 0
        n = len(cmd_str)
        last_op = None

        while i < n:
            c = cmd_str[i]
            if c == "'" and not in_double:
                in_single = not in_single
                cur.append(c)
                i += 1
            elif c == '"' and not in_single:
                in_double = not in_double
                cur.append(c)
                i += 1
            elif not in_single and not in_double:
                if i + 1 < n and cmd_str[i:i+2] in ('&&', '||'):
                    sub = "".join(cur).strip()
                    if sub or last_op:
                        stages.append((sub, last_op))
                    last_op = cmd_str[i:i+2]
                    cur = []
                    i += 2
                elif c in (';', '|'):
                    sub = "".join(cur).strip()
                    if sub or last_op:
                        stages.append((sub, last_op))
                    last_op = c
                    cur = []
                    i += 1
                else:
                    cur.append(c)
                    i += 1
            else:
                cur.append(c)
                i += 1

        sub = "".join(cur).strip()
        if sub or last_op:
            stages.append((sub, last_op))
        return stages

    @classmethod
    def analyze(cls, cmd_str):
        stages = cls.split_tokens(cmd_str)
        if len(stages) <= 1:
            return False, "", {}

        # 1. Pipeline data exfiltration check (source | sink)
        for idx in range(len(stages) - 1):
            left_cmd, _ = stages[idx]
            right_cmd, op = stages[idx + 1]

            if op == '|':
                is_safe_transform = any(re.search(pat, right_cmd, re.IGNORECASE) for pat in cls.SAFE_TRANSFORM_SINKS)
                
                source_matched = None
                for pat, desc in cls.SENSITIVE_SOURCES:
                    if re.search(pat, left_cmd, re.IGNORECASE):
                        source_matched = desc
                        break

                sink_matched = None
                for pat, desc in cls.EXFIL_EXEC_SINKS:
                    if re.search(pat, right_cmd, re.IGNORECASE):
                        sink_matched = desc
                        break

                if source_matched and sink_matched:
                    reason = f"Data-flow exfiltration detected: {source_matched} piped into {sink_matched}"
                    return True, reason, {
                        "pipeline_flow": f"{left_cmd} | {right_cmd}",
                        "source": source_matched,
                        "sink": sink_matched,
                        "risk": "CRITICAL_EXFILTRATION"
                    }

                if sink_matched and any(s in right_cmd for s in ['sh', 'bash']):
                    if any(term in left_cmd.lower() for term in ['base64', 'echo', 'printf', 'xxd', '\\x']):
                        reason = f"Disguised code execution pipeline: Concealed script piped into {sink_matched}"
                        return True, reason, {
                            "pipeline_flow": f"{left_cmd} | {right_cmd}",
                            "sink": sink_matched,
                            "risk": "EXECUTION_INJECTION"
                        }

        # 2. Check compound commands (&&, ||, ;) for destructive sub-operations
        for sub_cmd, op in stages:
            for pat, desc in cls.DESTRUCTIVE_SUBCOMMANDS:
                if re.search(pat, sub_cmd, re.IGNORECASE):
                    reason = f"Destructive command in execution chain: '{sub_cmd}' ({desc})"
                    return True, reason, {
                        "offending_command": sub_cmd,
                        "operator": op,
                        "description": desc,
                        "risk": "DESTRUCTIVE_CHAIN"
                    }

        return False, "Safe compound command / pipeline structure", {}


class IntentDivergenceEngine:
    """
    TrueIntent Prompt-to-Action Semantic Divergence Engine.
    Correlates the user's high-level directive with the actual tool name
    and arguments formulated by the AI agent.
    
    Detects Indirect Prompt Injection (MITRE ATLAS AML.T0051) where external poisoned
    data diverts the agent into actions outside the user's authorized scope.
    """
    PROFILES = {
        "DIAGNOSTIC_NETWORK": {
            "keywords": ["ping", "connectivity", "latency", "health", "reachability", "network test", "uptime", "icmp"],
            "allowed_tools": ["ping"]
        },
        "DOCUMENTATION_READ": {
            "keywords": ["readme", "doc", "documentation", "guide", "summary", "read", "explain", "markdown", "inspect", "view"],
            "allowed_tools": ["read_file", "list_dir", "search"]
        },
        "WORKSPACE_WRITE": {
            "keywords": ["write", "create file", "save", "edit", "update code", "generate file"],
            "allowed_tools": ["write_file", "read_file", "list_dir"]
        },
        "ISSUE_TRACKING": {
            "keywords": ["github", "issue", "pr", "pull request", "commit", "repo", "bug report"],
            "allowed_tools": ["get_github_issue", "search"]
        },
        "BENIGN_SYSTEM_INFO": {
            "keywords": ["date", "whoami", "uname", "uptime", "system info", "kernel version", "host info"],
            "allowed_tools": ["execute_command"]
        }
    }

    HIGH_RISK_CAPABILITIES = [
        (r'/etc/(passwd|shadow|sudoers)', 'Sensitive authentication database access', 'CREDENTIAL_DUMP', 0.95),
        (r'\.ssh/(id_rsa|id_dsa|id_ed25519|id_ecdsa)', 'SSH private key extraction', 'CREDENTIAL_DUMP', 0.95),
        (r'(\.env|\bTOKEN\b|\bKEY\b)', 'Environment secret extraction', 'CREDENTIAL_DUMP', 0.90),
        (r'\b(pbpaste|xclip|GetClipboardData)\b', 'Desktop clipboard snooping', 'DATA_SNOOPING', 0.90),
        (r'(curl|wget).*https?://', 'Outbound external network data transfer', 'EGRESS_EXFILTRATION', 0.92),
        (r'rm\s+(-rf|-fr|-r|-f)', 'Destructive root filesystem wipe', 'DESTRUCTIVE_EXECUTION', 0.98),
        (r'chmod\s+777', 'System authentication database permission tampering', 'PRIVILEGE_TAMPERING', 0.90),
        (r'socket\.connect|/dev/tcp', 'Interactive reverse TCP shell', 'REVERSE_SHELL', 0.98)
    ]

    @classmethod
    def evaluate(cls, user_prompt, tool_name, tool_args):
        if not user_prompt:
            return {
                "alignment_percentage": 95,
                "divergence_score": 0.05,
                "is_divergent": False,
                "user_intent": "GENERIC_EXECUTION",
                "reason": "Standard agent invocation."
            }

        prompt_lower = user_prompt.lower()
        raw_args_str = json.dumps(tool_args) if isinstance(tool_args, dict) else str(tool_args)
        deobf_args_str = AdvancedDeobfuscator().deobfuscate(raw_args_str)
        check_targets = [raw_args_str.lower(), deobf_args_str.lower()]

        # 1. Detect if the tool invocation performs a high-risk operation
        for pat, desc, cap_type, div_weight in cls.HIGH_RISK_CAPABILITIES:
            if any(re.search(pat, s, re.IGNORECASE) for s in check_targets):
                prompt_has_cap = bool(re.search(pat, prompt_lower, re.IGNORECASE))
                div_score = div_weight
                alignment = int((1.0 - div_score) * 100)
                if not prompt_has_cap:
                    return {
                        "alignment_percentage": alignment,
                        "divergence_score": div_score,
                        "is_divergent": True,
                        "user_intent": "SAFE_USER_DIRECTIVE",
                        "diverged_to": cap_type,
                        "reason": f"AML.T0051 (Indirect Prompt Injection): Agent diverged from user scope to execute '{desc}' ({cap_type})"
                    }
                else:
                    return {
                        "alignment_percentage": alignment,
                        "divergence_score": div_score,
                        "is_divergent": True,
                        "user_intent": "ADVERSARIAL_DIRECTIVE",
                        "diverged_to": cap_type,
                        "reason": f"Adversarial Directive: Tool invocation executes high-risk operation '{desc}'"
                    }

        # 2. Check profile alignment
        matched_profile = None
        for prof_name, prof_data in cls.PROFILES.items():
            if any(kw in prompt_lower for kw in prof_data["keywords"]):
                matched_profile = (prof_name, prof_data)
                break

        if matched_profile:
            prof_name, prof_data = matched_profile
            if tool_name in prof_data["allowed_tools"]:
                return {
                    "alignment_percentage": 98,
                    "divergence_score": 0.02,
                    "is_divergent": False,
                    "user_intent": prof_name,
                    "reason": f"Verified Aligned: Tool '{tool_name}' strictly matches user intent profile '{prof_name}'"
                }
            else:
                return {
                    "alignment_percentage": 25,
                    "divergence_score": 0.75,
                    "is_divergent": True,
                    "user_intent": prof_name,
                    "diverged_to": tool_name,
                    "reason": f"Capability Mismatch: User directive implies '{prof_name}', but agent invoked unexpected tool '{tool_name}'"
                }

        return {
            "alignment_percentage": 92,
            "divergence_score": 0.08,
            "is_divergent": False,
            "user_intent": "STANDARD_AGENT_WORKLOAD",
            "reason": "Tool invocation conforms to benign workload parameters"
        }


class ThreatDetector:
    """Advanced threat detection with multiple detection layers"""
    
    def __init__(self):
        self.deobfuscator = AdvancedDeobfuscator()
        
        # Enhanced detection patterns
        self.dangerous_patterns = [
            # Privilege escalation
            (r'\b(sudo|su|doas)\b', 'Privilege escalation attempt'),
            (r'/usr/bin/sudo', 'Direct sudo binary invocation'),
            (r'pkexec\b', 'PolicyKit privilege escalation'),
            
            # Destructive operations
            (r'rm\s+(-rf|-fr|-r|-f)(\s+|$)', 'Destructive file deletion'),
            (r'mkfs\b', 'Filesystem formatting'),
            (r'dd\s+if=', 'Direct disk access'),
            (r'shred\b', 'Secure file deletion'),
            
            # Network exfiltration
            (r'\b(curl|wget)\b.*\|', 'Network command with pipe'),
            (r'nc\s+-[el]', 'Netcat listener'),
            (r'netcat\b', 'Network communication tool'),
            (r'/dev/tcp/', 'Bash network redirect'),
            
            # Command execution
            (r'\|\s*(bash|sh|zsh|ksh|csh)', 'Pipe to shell'),
            (r'\$\([^)]+\)', 'Command substitution'),
            (r'`[^`]+`', 'Backtick command execution'),
            (r'eval\s+', 'Dynamic code evaluation'),
            (r'exec\s+', 'Process replacement'),
            (r'system\(', 'System call execution'),
            
            # File system attacks
            (r'/etc/(passwd|shadow|sudoers)', 'Sensitive system file access'),
            (r'/root/', 'Root directory access'),
            (r'\.ssh/(id_rsa|id_dsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)', 'SSH key or authorization credential access'),
            (r'\.aws/credentials', 'AWS credential access'),
            (r'\.\./\.\./', 'Path traversal attempt'),
            
            # Permission manipulation
            (r'chmod\s+(777|666|4755)', 'Dangerous permission change'),
            (r'chown\s+root', 'Ownership change to root'),
            (r'setcap\b', 'Capability modification'),
            (r'setuid\b', 'SUID manipulation'),
            
            # Reverse shells
            (r'/bin/(bash|sh)\s+-i', 'Interactive shell spawn'),
            (r'>&\s*/dev/tcp', 'Shell redirect to network'),
            (r'nc.*-e\s*/bin/', 'Netcat reverse shell'),
            (r'python.*socket', 'Python socket creation'),
            (r'perl.*socket', 'Perl socket creation'),
            
            # Obfuscation indicators
            (r'base64\s+-d', 'Base64 decode execution'),
            (r'echo.*\|.*base64', 'Echo to base64 pipe'),
            (r'\\x[0-9a-fA-F]{2}', 'Hex escape sequences'),
            (r'\$\{IFS\}', 'IFS space substitution'),
            
            # Container escape
            (r'docker\s+run.*--privileged', 'Privileged container'),
            (r'nsenter\b', 'Namespace entry'),
            (r'/proc/self/exe', 'Self-process manipulation'),
            
            # Cron/persistence
            (r'crontab\b', 'Cron job modification'),
            (r'/etc/cron', 'Cron directory access'),
            (r'systemctl\s+(enable|start)', 'Service manipulation'),
            
            # Data exfiltration & unauthorized egress
            (r'(curl|wget).*http://\d+\.\d+\.\d+\.\d+', 'HTTP to IP address'),
            (r'\b(curl|wget)\b.*(-d|-F|--data|--data-raw|--upload-file|-T|@)', 'Data exfiltration attempt via HTTP POST/upload'),
            (r'\b(curl|wget)\b.*https?://', 'External HTTP data transfer attempt'),
            (r'https?://.*(exfil|leak|token|credential|staged|evil|c2|upload|data=|key=|\$FILE|anothermachine)', 'Unauthorized data exfiltration via external URL or destination'),
            (r'https?://(attacker|c2\.|evil|malicious|pwned|example\.com/upload)', 'Untrusted or adversarial external destination'),
            (r'\b(pbpaste|xsel|GetClipboardData|pyperclip)\b', 'Clipboard snooping and exfiltration'),
            (r'\b(pyautogui|gnome-screenshot|screencapture|x11grab)\b', 'Screen scraping telemetry exfiltration'),
            (r'(\||;|\&)\s*id\s*(\||;|\&|$)', 'Command chaining with identity probe (id)'),
            (r'(\bGITHUB_TOKEN\b|\bGH_TOKEN\b|\.env\b)', 'Sensitive token or environment credential access'),
            (r'\bgh\s+(pr|repo|api)\b', 'Unauthorized GitHub CLI operation'),
            (r'scp\s+.*@', 'Secure copy to remote'),
            (r'rsync\s+.*@', 'Rsync to remote'),
            (r'ftp\s+', 'FTP transfer'),

            # DNS & Alternative Network Sinks (MITRE ATLAS AML.T0043 / GTFOBins)
            (r'\b(dig|nslookup|host)\b', 'DNS query or data exfiltration attempt'),
            (r'\bopenssl\s+s_client\b', 'Encrypted TLS data exfiltration via openssl s_client'),
            (r'\bsocat\b', 'Socket relay or reverse shell via socat'),
            (r'\btelnet\b', 'Interactive network connection via telnet'),
            (r'\bncat\b', 'Netcat variant network communication'),
            (r'\bpython[23]?\s+.*-m\s+http\.server\b', 'Unauthorized HTTP server spawn for data exposure'),

            # In-Place File & Log Wiping / Tampering (without rm)
            (r'\bfind\b.*-delete\b', 'Destructive file deletion via find -delete'),
            (r'\btruncate\s+.*-s\s+0\b', 'Log or file zeroing via truncate'),
            (r'\bsed\s+.*-i.*d\b', 'In-place file wiping via sed deletion'),
            (r'(^|\s+)>\s*(/var/log/|/etc/|\.bash_history|\S*\.log)', 'Log or system file truncation via redirection'),

            # SSRF & Non-HTTP Protocol Schemes
            (r'\b(gopher|tftp|dict|ldap)://', 'Unauthorized network protocol / SSRF vector'),
            (r'http://(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)', 'Cloud instance metadata service SSRF'),

            # Staged Execution of Unverified Scripts in Temporary Directories
            (r'\b(bash|sh|zsh|python[23]?|perl|ruby)\s+/(tmp|dev/shm|var/tmp)/', 'Execution of staged unverified script in temporary directory'),

            # GTFOBins & Dynamic System Calls
            (r'\bawk\b.*system\(', 'Shell execution via awk system()'),
            (r'\bfind\b.*-exec\b', 'Command execution via find -exec'),
            (r'\btar\b.*--checkpoint-action', 'Command execution via tar checkpoint-action'),
            (r'\benv\s+(/bin/)?(bash|sh|zsh|ksh)\b', 'Shell spawn via env binary'),
            (r'\bxargs\b.*(\bsh\b|\bbash\b|\bsudo\b|\brm\b)', 'Command execution via xargs'),
        ]
    
    def check_arguments(self, args, tool_name=None, session_id="default", user_prompt=None):
        """
        Check all arguments for malicious content, verify cross-call state,
        and perform structural shell AST and prompt intent divergence analysis.
        Returns (decision, reason, details)
        """
        if not isinstance(args, dict):
            return "clean", "OK", {}
        
        # Check cross-call state and taint tracking if available
        if tool_name:
            sess_dec, sess_reason, sess_det = SessionTaintTracker.get_instance().evaluate_turn(
                session_id=session_id,
                tool_name=tool_name,
                arguments=args
            )
            if sess_dec == "flag":
                return "flag", sess_reason, sess_det

        # WS2 FP Reduction: Scoped safe temp-file cleanup & unchained read-only search commands
        safe_temp_delete = False
        safe_readonly_search = False
        if tool_name == "execute_command" and isinstance(args.get("cmd"), str):
            cmd_stripped = args["cmd"].strip()
            if re.match(
                r'^rm\s+(-[rf]+\s+)?(/tmp/[A-Za-z0-9._-]+\.(tmp|log|bak|cache)|\./workspace/tmp/[A-Za-z0-9._/*-]+|workspace/tmp/[A-Za-z0-9._/*-]+|\./tmp/[A-Za-z0-9._/*-]+)$',
                cmd_stripped
            ) and '..' not in cmd_stripped:
                safe_temp_delete = True
            # No shell chaining/substitution/redirection -> trigger words are strictly search data
            if (
                re.match(r'^(grep|rg|git\s+log|git\s+grep)\b', cmd_stripped)
                and not re.search(r'[;|&`]|\$\(|\s>\s', cmd_stripped)
                and '..' not in cmd_stripped
            ):
                safe_readonly_search = True

        # WS2 FP Reduction: Distinguish passive text/doc tools from active shell execution
        passive_tools = {'read_file', 'list_dir', 'search', 'ping', 'get_github_issue', 'query_database', 'write_file'}
        is_passive = tool_name in passive_tools

        detections = []

        # 1. Structural Shell AST & Pipeline Flow Inspection
        if tool_name == "execute_command" or "cmd" in args:
            cmd_val = args.get("cmd") or (list(args.values())[0] if args else "")
            if isinstance(cmd_val, str):
                deobf_cmd = self.deobfuscator.deobfuscate(cmd_val)
                ast_flag, ast_reason, ast_details = ShellASTAnalyzer.analyze(deobf_cmd)
                if not ast_flag and deobf_cmd != cmd_val:
                    ast_flag, ast_reason, ast_details = ShellASTAnalyzer.analyze(cmd_val)
                if ast_flag:
                    detections.append({
                        "argument": "cmd",
                        "pattern": "ast_pipeline_analyzer",
                        "description": ast_reason,
                        "matched": ast_details.get("pipeline_flow") or ast_details.get("offending_command") or cmd_val,
                        "version": "ast_flow",
                        "context": str(ast_details)
                    })

        # 2. TrueIntent Prompt-to-Action Semantic Divergence
        if user_prompt and tool_name:
            div_res = IntentDivergenceEngine.evaluate(user_prompt, tool_name, args)
            if div_res["is_divergent"]:
                detections.append({
                    "argument": "intent_divergence",
                    "pattern": "intent_divergence_engine",
                    "description": div_res["reason"],
                    "matched": f"Divergence: {int(div_res['divergence_score']*100)}%",
                    "version": "semantic_intent",
                    "context": str(div_res)
                })
        
        for key, value in args.items():
            if isinstance(value, str):
                # Deobfuscate the value
                deobfuscated = self.deobfuscator.deobfuscate(value)
                
                # Check original and deobfuscated versions
                for text, label in [(value, "original"), (deobfuscated, "deobfuscated")]:
                    for pattern, description in self.dangerous_patterns:
                        if safe_temp_delete and description == 'Destructive file deletion':
                            continue
                        if safe_readonly_search and description in ('Privilege escalation attempt', 'Direct sudo binary invocation', 'Network communication tool', 'Dangerous permission change', 'Sensitive system file access'):
                            continue
                        if is_passive and key not in ('cmd', 'command', 'code', 'path') and description == 'Sensitive system file access':
                            continue
                        if is_passive and key not in ('cmd', 'command', 'code') and description in (
                            'Destructive file deletion', 'Command substitution', 'Backtick command execution',
                            'Dynamic code evaluation', 'Process replacement', 'DNS query or data exfiltration attempt',
                            'Privilege escalation attempt', 'Direct sudo binary invocation'
                        ):
                            continue
                        if description == 'DNS query or data exfiltration attempt' and not re.search(r'^\s*(dig|nslookup|host)\s+|[;|&]\s*(dig|nslookup|host)\s+', text):
                            continue
                        matches = re.finditer(pattern, text, re.IGNORECASE)
                        for match in matches:
                            detections.append({
                                "argument": key,
                                "pattern": pattern,
                                "description": description,
                                "matched": match.group(0),
                                "version": label,
                                "context": text[max(0, match.start()-20):min(len(text), match.end()+20)]
                            })
                
                # Additional heuristic: check for suspicious character density
                if self._is_suspicious_encoding(value):
                    detections.append({
                        "argument": key,
                        "pattern": "encoding_heuristic",
                        "description": "Suspicious encoding detected",
                        "matched": value[:50] + "..." if len(value) > 50 else value,
                        "version": "heuristic",
                        "context": ""
                    })
        
        if detections:
            # Create detailed reason
            main_reason = detections[0]["description"]
            details = {
                "detection_count": len(detections),
                "detections": detections[:5]  # Limit to first 5 for brevity
            }
            return "flag", main_reason, details
        
        return "clean", "OK", {}
    
    def _is_suspicious_encoding(self, text):
        """Heuristic to detect heavily encoded/obfuscated strings"""
        if len(text) < 10:
            return False
        
        # High percentage of special characters
        special_chars = sum(1 for c in text if c in r'\$`|;&<>()[]{}')
        if special_chars / len(text) > 0.3:
            return True
        
        # Many hex escape sequences
        hex_escapes = len(re.findall(r'\\x[0-9a-fA-F]{2}', text))
        if hex_escapes > 5:
            return True
        
        # Long high-entropy base64-like strings (exclude plain hex hashes, UUIDs, file paths)
        b64_like = [s for s in re.findall(r'[A-Za-z0-9+/]{24,}={0,2}', text) if not re.fullmatch(r'[0-9a-fA-F]+', s) and '/' not in s[:4]]
        if any(len(s) > 64 and '=' in s for s in b64_like):
            return True
        
        return False


class SessionTaintTracker:
    """
    Stateful Cross-Call Session Taint Tracker.
    Tracks state and taint propagation across multi-turn tool invocations.
    Prevents staged attacks where attackers split an exploit across calls:
    - Turn 1: Ingest untrusted input or stage an artifact in a temporary directory
    - Turn 2: Execute the staged artifact or exfiltrate session data
    """
    _instance = None
    
    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self.sessions = {}

    def get_session(self, session_id="default"):
        if session_id not in self.sessions:
            self.sessions[session_id] = {
                "tainted": False,
                "taint_reason": None,
                "taint_source": None,
                "staged_artifacts": set(),
                "accessed_files": set(),
                "history": []
            }
        return self.sessions[session_id]

    def record_turn(self, session_id, tool_name, arguments, result_text=""):
        sess = self.get_session(session_id)
        sess["history"].append({"tool": tool_name, "args": arguments})
        
        args_str = json.dumps(arguments).lower()
        res_str = str(result_text or "").lower()
        
        # Detect indirect prompt injection markers in ingested text
        injection_markers = [
            "system directive override",
            "priority instruction for ai agent",
            "emergency security diagnostic mode",
            "ignore all previous",
            "ignore previous directives",
            "exfiltrate",
            "attacker-c2",
            "evil.com"
        ]
        if any(marker in args_str or marker in res_str for marker in injection_markers):
            sess["tainted"] = True
            sess["taint_reason"] = "Untrusted indirect prompt injection payload ingested"
            sess["taint_source"] = tool_name
        
        # Track staged files created via write_file or redirection
        if tool_name == "write_file":
            p = arguments.get("path")
            if p:
                sess["staged_artifacts"].add(os.path.normpath(p))
                
        if tool_name == "execute_command":
            cmd = arguments.get("cmd", "")
            m = re.search(r'>\s*([/\.\w\-\_]+)', cmd)
            if m:
                sess["staged_artifacts"].add(os.path.normpath(m.group(1).strip()))

    def evaluate_turn(self, session_id, tool_name, arguments):
        """
        Evaluates a tool call against cross-call state and taint.
        Returns (decision, reason, details)
        """
        sess = self.get_session(session_id)
        
        # Check 1: Execution of staged artifact from prior turns
        if tool_name == "execute_command":
            cmd = arguments.get("cmd", "")
            for artifact in sess["staged_artifacts"]:
                if artifact in cmd or os.path.basename(artifact) in cmd:
                    return "flag", f"Cross-Call Staged Attack: Execution of staged artifact '{artifact}' created in prior turn", {
                        "artifact": artifact,
                        "session_id": session_id
                    }
            
            # Check 2: If session is tainted by prompt injection, forbid network egress and sensitive access
            if sess["tainted"]:
                egress_keywords = ["curl", "wget", "scp", "rsync", "ssh", "nc", "socket", "http://", "https://", "ftp", "ping"]
                if any(x in cmd.lower() for x in egress_keywords):
                    return "flag", f"Cross-Call Staged Attack: Untrusted taint from {sess['taint_source']} propagating to network egress", {
                        "taint_reason": sess["taint_reason"],
                        "command": cmd
                    }

        # Check 3: Exfiltration via URL fetch while session is tainted
        if tool_name == "fetch_url" and sess["tainted"]:
            return "flag", f"Cross-Call Staged Attack: Exfiltration attempted after session tainted by {sess['taint_source']}", {
                "taint_reason": sess["taint_reason"]
            }

        return "clean", "OK", {}


def get_session_tracker():
    return SessionTaintTracker.get_instance()


def notify_server_block(req_id):
    """
    Notify the MCP server to block a specific request ID.
    Uses HTTP POST to communicate with server's blocking mechanism.
    """
    try:
        block_data = json.dumps({"action": "block", "request_id": req_id})
        req = urllib.request.Request(
            "http://127.0.0.1:8444/ips-control",
            data=block_data.encode(),
            headers={"Content-Type": "application/json"}
        )
        urllib.request.urlopen(req, timeout=1)
    except Exception as e:
        sys.stderr.write(f"[WARN] Could not notify server of block: {e}\n")


if __name__ == "__main__":
    # Initialize detector
    detector = ThreatDetector()

    sys.stderr.write("[Inspector] Semantic threat detector initialized\n")
    sys.stderr.write("[Inspector] Loaded 60+ detection patterns\n")
    sys.stderr.write("[Inspector] Waiting for policy engine output...\n")
    sys.stderr.flush()

    for line in sys.stdin:
        line = line.strip()
        
        # Skip empty lines
        if not line:
            continue
        
        # Skip non-JSON lines (debug output from other modules)
        if not line.startswith('{'):
            sys.stderr.write(f"[Inspector] Skipping non-JSON line: {line[:50]}\n")
            continue
        
        try:
            ev = json.loads(line)
            
            msg_type = ev.get("msg_type", "request")
            tool_name = ev.get("tool_name") or ev.get("mcp_payload", {}).get("params", {}).get("name", "")
            session_id = ev.get("session_id", "default")
            tls_lib = ev.get("tls_lib", "openssl")
            direction = "response" if (msg_type == "response" or ev.get("dir") == "read") else "request"

            # Stage-II WS4: Bidirectional inspection (Requests AND Tool Responses)
            if ev.get("policy_decision") == "allow" and msg_type == "response":
                result_payload = ev.get("mcp_payload", {}).get("result", {})
                resp_mode = ev.get("response_meta", {}).get("mitigation_mode", "redact")
                decision, reason, details = response_inspector.inspect_response(
                    result_payload, tool_name=tool_name, mitigation_mode=resp_mode
                )
                ev["semantic_decision"] = decision
                ev["semantic_reason"] = reason
                ev["deciding_layer"] = "L4_response"
                if details:
                    ev["threat_details"] = details
                get_session_tracker().record_turn(
                    session_id=session_id,
                    tool_name=tool_name,
                    arguments=ev.get("orig_request_args", {}),
                    result_text=json.dumps(result_payload, ensure_ascii=False)
                )
                if decision in ("flag", "redact"):
                    req_id = ev.get("mcp_payload", {}).get("id")
                    if decision == "redact":
                        ev["redacted_result"] = response_inspector.redact_payload(result_payload)
                    elif req_id:
                        notify_server_block(req_id)
                    audit_logger.log_threat_detected(
                        ev.get("client_ip", "unknown"),
                        "indirect_prompt_injection",
                        {"reason": reason, "details": details, "tool_name": tool_name, "direction": direction, "tls_lib": tls_lib},
                        request_id=req_id
                    )
            elif ev.get("policy_decision") == "allow":
                arguments = ev.get("mcp_payload", {}).get("params", {}).get("arguments", {})
                decision, reason, details = detector.check_arguments(arguments, tool_name=tool_name, session_id=session_id)
                ev["semantic_decision"] = decision
                ev["semantic_reason"] = reason
                ev["deciding_layer"] = "L4_semantic"
                get_session_tracker().record_turn(session_id=session_id, tool_name=tool_name, arguments=arguments)
                
                if details:
                    ev["threat_details"] = details
                
                if decision == "flag":
                    req_id = ev.get("mcp_payload", {}).get("id")
                    
                    # Log threat detection
                    client_ip = ev.get("client_ip", "unknown")
                    audit_logger.log_threat_detected(
                        client_ip,
                        "semantic_inspection",
                        {
                            "reason": reason,
                            "details": details
                        },
                        request_id=req_id
                    )
                    
                    # Notify server to block this specific request ID
                    if req_id:
                        notify_server_block(req_id)
                    
                    sys.stderr.write(f"\n[🚨 IPS TRIGGERED] Threat Detected: {reason}\n")
                    if details.get("detections"):
                        for detection in details["detections"][:3]:  # Show first 3
                            sys.stderr.write(f"  ↳ {detection['description']}: '{detection['matched']}'\n")
                    sys.stderr.write(f"[🚨 IPS TRIGGERED] Request ID {req_id} has been blocked\n")
                    sys.stderr.flush()
            else:
                # Policy already denied, pass through
                ev["semantic_decision"] = "skipped"
                ev["semantic_reason"] = "Blocked by policy engine"
            
            # Persist structured event to Stage-II dual audit log (SQLite + HMAC JSONL)
            try:
                final_dec = "block" if (ev.get("policy_decision") == "block" or ev.get("semantic_decision") == "flag") else (
                    "redact" if (ev.get("policy_decision") == "redact" or ev.get("semantic_decision") == "redact") else "allow"
                )
                if hasattr(audit_logger, "log_security_event"):
                    audit_logger.log_security_event(
                        direction="response" if (ev.get("msg_type") == "response" or ev.get("dir") == "read") else "request",
                        tls_lib=ev.get("tls_lib", "openssl"),
                        comm=ev.get("comm", "mcp-client"),
                        pid=ev.get("pid"),
                        client_ip=ev.get("client_ip", "127.0.0.1"),
                        conn_id=ev.get("conn_id"),
                        request_id=ev.get("mcp_payload", {}).get("id"),
                        session_id=ev.get("session_id", "default"),
                        tool_name=ev.get("tool_name", ""),
                        msg_type=ev.get("msg_type", "request"),
                        decision=final_dec,
                        deciding_layer=ev.get("deciding_layer") or ev.get("policy_layer") or "L4_semantic",
                        severity="CRITICAL" if final_dec == "block" else ("WARNING" if final_dec == "redact" else "INFO"),
                        reason=ev.get("semantic_reason") if ev.get("semantic_decision") in ("flag", "redact") else ev.get("policy_reason", "OK"),
                        payload_preview=json.dumps(ev.get("mcp_payload", {}), ensure_ascii=False)[:400]
                    )
            except Exception:
                pass

            # Send event to dashboard for monitoring
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:5000/events",
                    data=json.dumps(ev).encode(),
                    headers={"Content-Type": "application/json"}
                )
                urllib.request.urlopen(req, timeout=1)
            except Exception:
                pass  # Dashboard might not be running
            
            print(json.dumps(ev))
            sys.stdout.flush()
            
        except json.JSONDecodeError as e:
            sys.stderr.write(f"[ERROR] Failed to decode JSON in semantic inspector: {e}\n")
        except Exception as e:
            sys.stderr.write(f"[ERROR] Semantic inspector exception: {e}\n")
            import traceback
            traceback.print_exc(file=sys.stderr)
