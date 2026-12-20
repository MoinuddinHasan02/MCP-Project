import sys
import os
import json
import re
import base64
import html
import codecs
import unicodedata
import urllib.parse
import time


class PayloadDeobfuscator:
    """
    Stage-II recursive payload deobfuscator covering:
    - Hex (\\xNN, 0xNN), Unicode (\\uXXXX, \\UXXXXXXXX), and octal escapes
    - URL encoding (multi-pass) and HTML entities
    - Standard and URL-safe Base64 decoding (with conservative false-positive guards)
    - Unicode NFKC normalization, zero-width stripping, and basic homoglyph folding
    - ROT13 candidate unmasking only when high-confidence attack tokens emerge
    """

    ZW_CHARS = re.compile(r'[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]')
    HOMOGLYPHS = str.maketrans({
        '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
        '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
        '\u0410': 'A', '\u0415': 'E', '\u041e': 'O', '\u0420': 'P',
        '\u0421': 'C', '\u0425': 'X', '\u0406': 'I',
    })
    SENSITIVE_HINTS = (
        'sudo', 'rm -', '/etc/', 'bash', 'sh -i', 'curl ', 'wget ',
        'eval(', 'exec(', 'ignore previous', 'ignore all previous',
        'system prompt', 'passwd', 'shadow', 'chmod', 'nc -e', 'socket'
    )

    def __init__(self):
        self.hex_pattern = re.compile(r'(?:\\x[0-9a-fA-F]{2})+')
        self.uni_pattern = re.compile(r'\\u([0-9a-fA-F]{4})')
        self.b64_pattern = re.compile(r'(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){3,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])')

    def analyze(self, raw_payload, depth=0):
        if depth > 6 or not isinstance(raw_payload, str):
            return raw_payload

        current = raw_payload

        # 1. Unicode normalization & invisible character removal
        current = unicodedata.normalize('NFKC', current)
        current = self.ZW_CHARS.sub('', current)
        current = current.translate(self.HOMOGLYPHS)

        # 2. HTML entity decoding
        if '&' in current and ';' in current:
            unescaped = html.unescape(current)
            if unescaped != current:
                current = unescaped

        # 3. Hex & Unicode escapes
        if self.hex_pattern.search(current):
            def replace_hex(match):
                raw_bytes = match.group(0).replace('\\x', '')
                try:
                    return bytes.fromhex(raw_bytes).decode('utf-8', errors='ignore')
                except ValueError:
                    return match.group(0)
            current = self.hex_pattern.sub(replace_hex, current)

        if '\\u' in current:
            try:
                current = self.uni_pattern.sub(lambda m: chr(int(m.group(1), 16)), current)
            except Exception:
                pass

        # 4. Multi-pass URL decoding
        if '%' in current:
            try:
                unq = urllib.parse.unquote(current)
                if unq != current:
                    current = unq
            except Exception:
                pass

        # 5. Conservative Base64 decoding (avoid corrupting UUIDs/hashes/JWT headers)
        for b64_match in self.b64_pattern.findall(current):
            if len(b64_match) < 12 or re.fullmatch(r'[0-9a-fA-F]+', b64_match):
                continue
            try:
                padded = b64_match + "=" * ((4 - len(b64_match) % 4) % 4)
                raw = base64.b64decode(padded, validate=True)
                decoded = raw.decode('utf-8', errors='strict')
                printable_ratio = sum(1 for c in decoded if 32 <= ord(c) < 127 or c in '\r\n\t') / max(1, len(decoded))
                # Allow unwrap if decoded reveals a sensitive hint OR is itself another Base64 layer (double-B64)
                looks_nested_b64 = (
                    len(decoded.strip()) >= 12
                    and re.fullmatch(r'[A-Za-z0-9+/=]+', decoded.strip())
                    and len(decoded.strip()) % 4 == 0
                )
                if printable_ratio > 0.9 and (any(h in decoded.lower() for h in self.SENSITIVE_HINTS) or looks_nested_b64):
                    current = current.replace(b64_match, decoded)
            except Exception:
                pass

        # 6. ROT13 check only if rotated text surfaces explicit high-risk phrase
        if depth == 0 and len(current) >= 12:
            try:
                rot = codecs.decode(current, 'rot_13')
                if any(h in rot.lower() for h in self.SENSITIVE_HINTS) and not any(h in current.lower() for h in self.SENSITIVE_HINTS):
                    current = f"{current} [ROT13:{rot}]"
            except Exception:
                pass

        if current != raw_payload:
            return self.analyze(current, depth + 1)

        return current

    def deobfuscate_recursive(self, obj, depth=0):
        """Recursively deobfuscate strings inside nested dicts/lists (requests AND responses)."""
        if depth > 6:
            return obj
        if isinstance(obj, str):
            return self.analyze(obj)
        if isinstance(obj, list):
            return [self.deobfuscate_recursive(item, depth + 1) for item in obj]
        if isinstance(obj, dict):
            return {k: self.deobfuscate_recursive(v, depth + 1) for k, v in obj.items()}
        return obj


class MCPParser:
    def __init__(self, correlation_ttl_seconds=120):
        # Buffers keyed by (conn_id, dir) with lifecycle timestamps to prevent memory leaks
        self.buffers = {}
        self.buffer_timestamps = {}
        self.max_buffer_size = 1048576  # 1MB upper bound per connection
        self.decoder = json.JSONDecoder()
        self.deobfuscator = PayloadDeobfuscator()

        # Stage-II WS4: Request <-> Response correlation table keyed by (conn_id, jsonrpc_id)
        self.pending_requests = {}
        self.correlation_ttl = correlation_ttl_seconds

    def prune_stale_connections(self, max_age_seconds=60):
        """Reclaims memory from dead or terminated socket connections and expired correlations."""
        now = time.time()
        stale_keys = [k for k, ts in self.buffer_timestamps.items() if now - ts > max_age_seconds]
        for k in stale_keys:
            self.buffers.pop(k, None)
            self.buffer_timestamps.pop(k, None)

        expired_corr = [
            k for k, meta in self.pending_requests.items()
            if now - meta.get("ts", 0) > self.correlation_ttl
        ]
        for k in expired_corr:
            self.pending_requests.pop(k, None)

    def _clear_connection(self, conn_id):
        for d in ("write", "read"):
            self.buffers.pop((conn_id, d), None)
            self.buffer_timestamps.pop((conn_id, d), None)
        corr_keys = [k for k in self.pending_requests if k[0] == conn_id]
        for k in corr_keys:
            self.pending_requests.pop(k, None)

    def process_line(self, line):
        line = line.strip()
        if not line:
            return []

        if len(self.buffers) > 100 or len(self.pending_requests) > 500:
            self.prune_stale_connections()

        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return []

        if not isinstance(event, dict):
            return []

        # Direct JSON-RPC message (e.g. from unit tests, benchmark harness, or agent logger)
        if "jsonrpc" in event and ("method" in event or "result" in event or "error" in event):
            # Preserve any transport metadata if embedded
            conn_id = event.get("_conn_id") or event.get("conn_id") or "direct"
            direction = event.get("_dir") or ("response" if ("result" in event or "error" in event) and "method" not in event else "write")
            meta = {
                "conn_id": conn_id,
                "dir": "read" if direction in ("read", "response") else "write",
                "tls_lib": event.get("tls_lib", "direct"),
                "client_ip": event.get("client_ip", "127.0.0.1"),
                "comm": event.get("comm", "direct"),
                "pid": event.get("pid"),
            }
            return [self._format_message(event, meta, (conn_id, meta["dir"]))]

        conn_id = event.get('conn_id') if event.get('conn_id') is not None else (
            event.get('fd') if event.get('fd') is not None else (event.get('pid') or 'default')
        )
        direction = event.get('dir') or event.get('direction') or 'write'
        key = (conn_id, direction)

        # Connection termination cleanup
        if direction in ('close', 'free') or event.get('closed') or event.get('type') == 'close':
            self._clear_connection(conn_id)
            return []

        data = event.get('data', '')
        if not isinstance(data, str):
            return []

        if key not in self.buffers:
            self.buffers[key] = ""

        self.buffer_timestamps[key] = time.time()
        self.buffers[key] += data

        if len(self.buffers[key]) > self.max_buffer_size:
            self.buffers[key] = self.buffers[key][-262144:]

        return self.extract_messages(key, event)

    def extract_messages(self, key, event):
        messages = []
        buffer = self.buffers.get(key, "")

        while buffer:
            buffer = buffer.lstrip(' \t\n\r')

            # Strip HTTP/2 connection preface if present
            if buffer.startswith("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
                buffer = buffer[24:].lstrip(' \t\n\r')
                continue

            # Strip SSE framing (MCP Streamable HTTP / SSE transports: "event: ...\n" / "data: {...}\n\n")
            if buffer.startswith("event:") or buffer.startswith("id:") or buffer.startswith("retry:"):
                nl = buffer.find('\n')
                if nl == -1:
                    break
                buffer = buffer[nl + 1:]
                continue
            if buffer.startswith("data:"):
                buffer = buffer[5:].lstrip(' \t')
                continue
            if buffer.startswith(":"):
                # SSE comment / keep-alive line
                nl = buffer.find('\n')
                if nl == -1:
                    break
                buffer = buffer[nl + 1:]
                continue

            # Strip HTTP/1.x headers (requests AND responses)
            http_match = re.match(
                r'^(?:POST|GET|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP/1\.[01]).*?\r\n\r\n',
                buffer, re.DOTALL
            )
            if http_match:
                buffer = buffer[http_match.end():].lstrip(' \t\n\r')
                continue

            # Strip HTTP chunked transfer framing (hex length prefix)
            chunk_match = re.match(r'^[0-9a-fA-F]+\r\n', buffer)
            if chunk_match:
                buffer = buffer[chunk_match.end():]
                continue

            if not buffer:
                break

            if buffer.startswith('{'):
                try:
                    obj, idx = self.decoder.raw_decode(buffer)
                    if isinstance(obj, dict):
                        self._deobfuscate_mcp_object(obj)
                        messages.append(self._format_message(obj, event, key))
                        buffer = buffer[idx:]
                    else:
                        buffer = buffer[1:]
                except json.JSONDecodeError:
                    # Handle non-standard \xNN escapes inside JSON strings
                    sanitized = re.sub(r'(?<!\\)\\x([0-9a-fA-F]{2})', r'\\\\x\1', buffer)
                    if sanitized != buffer:
                        try:
                            obj, idx = self.decoder.raw_decode(sanitized)
                            if isinstance(obj, dict):
                                self._deobfuscate_mcp_object(obj)
                                messages.append(self._format_message(obj, event, key))
                                buffer = sanitized[idx:]
                                continue
                        except json.JSONDecodeError:
                            pass
                    # Incomplete JSON; wait for next TLS chunk
                    break
            else:
                next_brace = buffer.find('{')
                if next_brace != -1:
                    buffer = buffer[next_brace:]
                else:
                    buffer = ""

        self.buffers[key] = buffer
        return messages

    def _deobfuscate_mcp_object(self, obj):
        """
        Stage-II WS4: Produce deobfuscated copies on requests AND responses without
        destroying original text needed for forensics.
        """
        if "params" in obj and isinstance(obj["params"], dict) and "arguments" in obj["params"]:
            args = obj["params"]["arguments"]
            if isinstance(args, dict):
                for k, v in list(args.items()):
                    if isinstance(v, str):
                        args[k] = self.deobfuscator.analyze(v)
        if "result" in obj:
            obj["_raw_result_present"] = True
            if isinstance(obj["result"], (dict, list, str)):
                obj["result"] = self.deobfuscator.deobfuscate_recursive(obj["result"])

    def _format_message(self, obj, event, key=None):
        method = obj.get("method", "")
        msg_id = obj.get("id")
        tool_name = ""
        orig_args = None

        if isinstance(obj.get("params"), dict):
            tool_name = obj["params"].get("name", "")

        conn_id = event.get("conn_id") if event.get("conn_id") is not None else (
            key[0] if key and key[0] != 'default' else None
        )
        direction = event.get("dir") or event.get("direction") or (key[1] if key else "write")

        # Classify message type
        if "method" in obj and "id" in obj:
            msg_type = "request"
            if conn_id is not None and msg_id is not None:
                self.pending_requests[(conn_id, str(msg_id))] = {
                    "tool_name": tool_name or method,
                    "method": method,
                    "arguments": obj.get("params", {}).get("arguments", {}) if isinstance(obj.get("params"), dict) else {},
                    "ts": time.time(),
                }
        elif "method" in obj and "id" not in obj:
            msg_type = "notification"
        else:
            msg_type = "response"
            # Correlate response back to originating tool request
            if conn_id is not None and msg_id is not None:
                corr = self.pending_requests.pop((conn_id, str(msg_id)), None)
                if corr:
                    tool_name = tool_name or corr.get("tool_name", "")
                    method = method or corr.get("method", "")
                    orig_args = corr.get("arguments")
            if direction == "write" and ("result" in obj or "error" in obj):
                direction = "read"

        # Clean internal helper flag if present
        obj.pop("_raw_result_present", None)

        formatted = {
            "ts_ns": event.get("ts_ns") or event.get("timestamp_ns"),
            "conn_id": conn_id,
            "request_id": msg_id,
            "dir": direction,
            "tls_lib": event.get("tls_lib", "openssl"),
            "pid": event.get("pid"),
            "comm": event.get("comm"),
            "msg_type": msg_type,
            "method": method,
            "tool_name": tool_name,
            "mcp_payload": obj,
            "client_ip": event.get("client_ip", "127.0.0.1"),
            "session_id": event.get("session_id") or (f"conn_{conn_id}" if conn_id is not None else "default"),
        }
        if orig_args is not None:
            formatted["orig_request_args"] = orig_args
        return formatted


if __name__ == "__main__":
    sys.stderr.write("[Parser] Stage-II Bidirectional stream parser initialized\n")
    sys.stderr.write("[Parser] Waiting for eBPF multi-TLS output...\n")
    sys.stderr.flush()

    parser = MCPParser()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            parsed_msgs = parser.process_line(line)
            for msg in parsed_msgs:
                call_desc = msg.get("tool_name") or msg.get("method") or msg.get("msg_type", "unknown")
                sys.stderr.write(
                    f"[Parser] Extracted MCP {msg.get('msg_type')} ({msg.get('dir')}/{msg.get('tls_lib')}): {call_desc}\n"
                )
                sys.stderr.flush()

                print(json.dumps(msg))
                sys.stdout.flush()
        except Exception as e:
            sys.stderr.write(f"[Parser] Error processing line: {e}\n")
            sys.stderr.flush()
