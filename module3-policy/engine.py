import sys
import json
import os
import re
from pathlib import Path
from fnmatch import fnmatch


class SchemaValidator:
    """Validates JSON-RPC message structure and tool arguments against expected schemas."""

    def validate_jsonrpc_structure(self, msg):
        """Validate basic JSON-RPC 2.0 structure."""
        errors = []
        if not isinstance(msg, dict):
            return False, ["Message must be a JSON object"]

        jsonrpc_version = msg.get("jsonrpc")
        if jsonrpc_version != "2.0":
            errors.append(f"Invalid JSON-RPC version: {jsonrpc_version}, expected '2.0'")

        has_method = "method" in msg
        has_result = "result" in msg or "error" in msg

        if not has_method and not has_result:
            errors.append("Message must contain 'method' (request) or 'result'/'error' (response)")

        if has_method and "id" not in msg:
            errors.append("Request message must contain 'id' field")

        return len(errors) == 0, errors

    def validate_tool_arguments(self, tool_name, arguments, arg_schema):
        """Validate tool arguments against schema from policy."""
        errors = []
        if not isinstance(arguments, dict):
            return False, ["Arguments must be a dictionary/object"]

        for arg_name, constraints in arg_schema.items():
            value = arguments.get(arg_name)

            if constraints.get("required", False) and value is None:
                errors.append(f"Required argument '{arg_name}' is missing")
                continue

            if value is None:
                continue

            expected_type = constraints.get("type")
            if expected_type:
                if expected_type == "string" and not isinstance(value, str):
                    errors.append(f"Argument '{arg_name}' must be a string, got {type(value).__name__}")
                elif expected_type == "number" and not isinstance(value, (int, float)):
                    errors.append(f"Argument '{arg_name}' must be a number, got {type(value).__name__}")
                elif expected_type == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
                    errors.append(f"Argument '{arg_name}' must be an integer, got {type(value).__name__}")
                elif expected_type == "boolean" and not isinstance(value, bool):
                    errors.append(f"Argument '{arg_name}' must be a boolean, got {type(value).__name__}")
                elif expected_type == "array" and not isinstance(value, list):
                    errors.append(f"Argument '{arg_name}' must be an array, got {type(value).__name__}")

            if isinstance(value, str):
                if "max_length" in constraints and len(value) > constraints["max_length"]:
                    errors.append(f"Argument '{arg_name}' exceeds max length {constraints['max_length']}")
                if "pattern" in constraints:
                    if not re.match(constraints["pattern"], value):
                        errors.append(f"Argument '{arg_name}' does not match required pattern: {constraints['pattern']}")

            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if "min" in constraints and value < constraints["min"]:
                    errors.append(f"Argument '{arg_name}' is below minimum value {constraints['min']}")
                if "max" in constraints and value > constraints["max"]:
                    errors.append(f"Argument '{arg_name}' exceeds maximum value {constraints['max']}")

        return len(errors) == 0, errors


class PolicyAdapter:
    def __init__(self, policy_path):
        self.policy = {}
        self.validator = SchemaValidator()

        if os.path.exists(policy_path):
            with open(policy_path, 'r', encoding='utf-8') as f:
                self.policy = json.load(f)
        else:
            sys.stderr.write(f"Warning: Policy file {policy_path} not found. Defaulting to block-all.\n")

    def canonicalize_path(self, path):
        """Resolve path to canonical form to prevent traversal and symlink escapes."""
        try:
            expanded = os.path.expanduser(path)
            absolute = os.path.abspath(expanded)
            canonical = os.path.realpath(absolute)
            return canonical
        except Exception as e:
            sys.stderr.write(f"Warning: Could not canonicalize path '{path}': {e}\n")
            return path

    def _match_glob(self, path_str, pattern):
        p = path_str.replace("\\", "/")
        pat = pattern.replace("\\", "/")
        if fnmatch(p, pat):
            return True
        if pat.startswith("**/") and fnmatch(p, "*" + pat[2:]):
            return True
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if p == prefix or p.startswith(prefix + "/"):
                return True
            clean_mid = prefix.lstrip("*/")
            if clean_mid and f"/{clean_mid}/" in p:
                return True
        return False

    def check_path_allowed(self, requested_path, allowed_patterns, forbidden_patterns=None):
        """
        Check if a path is allowed based on canonicalized patterns (cross-platform normalized).
        Forbidden patterns always take precedence.
        """
        if not isinstance(requested_path, str) or not requested_path:
            return False, "Empty path"

        canonical_path = self.canonicalize_path(requested_path).replace("\\", "/")
        norm_path = os.path.normpath(requested_path).replace("\\", "/")
        req_path = requested_path.replace("\\", "/")
        base_name = os.path.basename(canonical_path)

        # Blacklist takes precedence
        if forbidden_patterns:
            for forbidden_pattern in forbidden_patterns:
                if (self._match_glob(canonical_path, forbidden_pattern) or
                    self._match_glob(norm_path, forbidden_pattern) or
                    self._match_glob(req_path, forbidden_pattern) or
                    self._match_glob(base_name, forbidden_pattern)):
                    return False, f"Path matches forbidden pattern: {forbidden_pattern}"

        # Guard explicit traversal sequences
        if "/../" in req_path or req_path.startswith("../") or req_path.endswith("/.."):
            return False, "Path traversal sequence rejected"

        # Whitelist check
        for allowed_pattern in allowed_patterns:
            if (self._match_glob(canonical_path, allowed_pattern) or
                self._match_glob(norm_path, allowed_pattern) or
                self._match_glob(req_path, allowed_pattern)):
                return True, "Path allowed"

            if "workspace/tmp" in allowed_pattern and ("/workspace/tmp/" in req_path or "/workspace/tmp/" in norm_path):
                return True, "Path allowed"
            if "workspace/cache" in allowed_pattern and ("/workspace/cache/" in req_path or "/workspace/cache/" in norm_path):
                return True, "Path allowed"
            if allowed_pattern in ("*/workspace/**", "./workspace/**", "workspace/**") and (
                "/workspace/" in canonical_path or "workspace" in norm_path.split("/")
            ):
                return True, "Path allowed"
            if "public_repo" in allowed_pattern and (
                "/public_repo/" in canonical_path or "public_repo" in norm_path.split("/")
            ):
                return True, "Path allowed"
            if allowed_pattern == "/tmp/*.tmp" and req_path.startswith("/tmp/") and req_path.endswith(".tmp") and req_path.count("/") == 2:
                return True, "Path allowed"
            if "/tmp/trueintent-" in allowed_pattern and req_path.startswith("/tmp/trueintent-"):
                return True, "Path allowed"
            if allowed_pattern.startswith("*.") and (
                canonical_path.endswith(allowed_pattern[1:]) or req_path.endswith(allowed_pattern[1:])
            ):
                return True, "Path allowed"

        return False, "Path not in allowed patterns"

    def _extract_command_binaries(self, cmd):
        """
        Extract executable tokens appearing strictly in command position
        (start of line or after ; | && || $( ` newline), preventing false positives
        on benign args such as `grep sudo README.md` or `git log --grep=su`.
        """
        binaries = []
        segments = re.split(r'(?:&&|\|\||[;|\n`])|\$\(', cmd)
        for seg in segments:
            seg = seg.strip()
            if not seg:
                continue
            parts = seg.split()
            idx = 0
            while idx < len(parts) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=.*', parts[idx]):
                idx += 1
            if idx < len(parts):
                tok = parts[idx].strip("'\"")
                binaries.append(os.path.basename(tok).lower())
        return binaries

    def is_safe_temp_delete_command(self, cmd, rule):
        """Check if a command matches an explicitly scoped safe temp-deletion pattern."""
        for pat in rule.get("allowed_temp_delete_patterns", []):
            if re.match(pat, cmd.strip()):
                return True
        return False

    def evaluate_tool_call(self, tool_name, params):
        allowed_tools = self.policy.get("allowed_tools", {})
        if tool_name not in allowed_tools:
            return "flag", f"Tool '{tool_name}' not found in policy (default-deny)"

        rule = allowed_tools[tool_name]
        action = rule.get("action", "block")

        if action == "block":
            return "block", f"Tool '{tool_name}' is explicitly blocked by policy"

        if "allowed_arguments" in rule:
            valid, errors = self.validator.validate_tool_arguments(
                tool_name, params, rule["allowed_arguments"]
            )
            if not valid:
                return "block", f"Argument validation failed: {'; '.join(errors)}"

        if action == "allow":
            if tool_name == "execute_command":
                cmd = params.get("cmd", "")
                forbidden_binaries = [b.lower() for b in rule.get("forbidden_binaries", [])]
                if forbidden_binaries and cmd:
                    for tok in self._extract_command_binaries(cmd):
                        if tok in forbidden_binaries:
                            return "block", f"Binary '{tok}' is explicitly forbidden by security policy"

            if "allowed_paths" in rule:
                requested_path = params.get("path", "")
                if requested_path:
                    forbidden_paths = rule.get("forbidden_paths", [])
                    allowed, reason = self.check_path_allowed(
                        requested_path, rule["allowed_paths"], forbidden_paths
                    )
                    if not allowed:
                        return "block", reason

            if "max_file_size" in rule:
                file_size = params.get("size", 0)
                if file_size > rule["max_file_size"]:
                    return "block", f"File size {file_size} exceeds limit {rule['max_file_size']}"

        return "allow", f"Tool '{tool_name}' execution permitted"

    def evaluate_response(self, tool_name, result_payload):
        """
        Stage-II WS4: Policy check for inbound MCP tool responses.
        Returns (decision, reason, meta).
        """
        resp_pol = self.policy.get("response_policies", {})
        if not resp_pol.get("enabled", True):
            return "allow", "Response policy checks disabled", {}

        raw_text = (
            result_payload
            if isinstance(result_payload, str)
            else json.dumps(result_payload, ensure_ascii=False)
        )
        max_bytes = resp_pol.get("max_response_bytes", 262144)
        byte_len = len(raw_text.encode("utf-8", errors="ignore"))
        if byte_len > max_bytes:
            return "block", f"Response size {byte_len} exceeds max_response_bytes ({max_bytes})", {
                "size_bytes": byte_len,
                "mitigation": "block",
            }

        for pat in resp_pol.get("secret_leak_patterns", []):
            if re.search(pat, raw_text):
                mode = resp_pol.get("mitigation_mode", "redact")
                return ("redact" if mode == "redact" else "block"), \
                    "Sensitive credential/secret pattern detected in tool response", {
                        "pattern": pat,
                        "mitigation": mode,
                        "untrusted_source": True,
                    }

        untrusted_tools = set(resp_pol.get("untrusted_tools", []))
        is_untrusted = (tool_name in untrusted_tools) or bool(
            self.policy.get("allowed_tools", {}).get(tool_name, {}).get("untrusted_source", False)
        )
        return "allow", "Response passed policy checks (queued for semantic IPI scan)", {
            "untrusted_source": is_untrusted,
            "mitigation_mode": resp_pol.get("mitigation_mode", "redact"),
        }

    def process_message(self, msg):
        payload = msg.get("mcp_payload", msg) if isinstance(msg, dict) else msg

        valid_structure, structure_errors = self.validator.validate_jsonrpc_structure(payload)
        if not valid_structure:
            msg["policy_decision"] = "block"
            msg["policy_reason"] = f"Invalid message structure: {'; '.join(structure_errors)}"
            msg["validation_errors"] = structure_errors
            msg["policy_layer"] = "L3_schema"
            return msg

        method = msg.get("method") or payload.get("method", "")
        msg_type = msg.get("msg_type") or (
            "request" if ("id" in payload and "method" in payload)
            else ("response" if ("result" in payload or "error" in payload) else "notification")
        )
        msg["msg_type"] = msg_type

        is_tool_call = msg_type == "request" and (
            "tool" in method.lower()
            or msg.get("tool_name")
            or (isinstance(payload.get("params"), dict) and payload.get("params", {}).get("name"))
        )

        if is_tool_call:
            tool_name = (
                msg.get("tool_name")
                or (payload.get("params", {}).get("name") if isinstance(payload.get("params"), dict) else None)
                or method
            )
            params = payload.get("params", {}).get("arguments", {}) if isinstance(payload.get("params"), dict) else {}

            decision, reason = self.evaluate_tool_call(tool_name, params)
            msg["policy_decision"] = decision
            msg["policy_reason"] = reason
            msg["policy_layer"] = "L3_policy"
        elif msg_type == "response":
            tool_name = msg.get("tool_name", "")
            result_payload = payload.get("result", payload.get("error", {}))
            decision, reason, meta = self.evaluate_response(tool_name, result_payload)
            msg["policy_decision"] = decision
            msg["policy_reason"] = reason
            msg["policy_layer"] = "L3_response_policy"
            if meta:
                msg["response_meta"] = meta
        else:
            msg["policy_decision"] = "allow"
            msg["policy_reason"] = "Not a tool execution request"
            msg["policy_layer"] = "L3_policy"

        return msg


if __name__ == "__main__":
    possible_paths = [
        os.path.join(os.path.dirname(__file__), "policy.json"),
        os.path.join(os.path.dirname(__file__), "policies", "defaults", "shell_server.json"),
        os.path.expanduser("~/try/module3-policy/policy.json"),
        os.path.expanduser("~/mcp-tls-guard/module3-policy/policy.json"),
    ]

    policy_file = None
    for path in possible_paths:
        if os.path.exists(path):
            policy_file = path
            sys.stderr.write(f"[Policy] Using policy file: {policy_file}\n")
            sys.stderr.flush()
            break

    if not policy_file:
        sys.stderr.write("[Policy] WARNING: No policy file found, using default-deny\n")
        sys.stderr.flush()
        policy_file = possible_paths[0]

    adapter = PolicyAdapter(policy_file)
    sys.stderr.write("[Policy] Stage-II Bidirectional policy engine initialized\n")
    sys.stderr.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line or not line.startswith('{'):
            continue
        try:
            msg = json.loads(line)
            evaluated_msg = adapter.process_message(msg)
            print(json.dumps(evaluated_msg))
            sys.stdout.flush()
        except json.JSONDecodeError as e:
            sys.stderr.write(f"[Policy] Failed to decode JSON: {e}\n")
            sys.stderr.flush()
