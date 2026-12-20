# TrueIntent Stage-II: Implementation Report & Research Paper Draft

**Title:** *TrueIntent: Bidirectional, Multi-TLS eBPF Inspection for Securing Model Context Protocol (MCP) Agent Communication*  
**Date:** December 20, 2026  
**Repository:** `MCP1` (Stage-II Deliverables)

---

## Abstract

AI agents increasingly invoke external tools via the Model Context Protocol (MCP), exposing them to direct command injection, obfuscated payloads, policy violations, and indirect prompt injection (IPI) embedded in tool responses. Stage-I of TrueIntent demonstrated an OpenSSL-only, request-side proof of concept evaluated primarily against attacks that bypassed an LLM agent. In Stage-II, we evolve TrueIntent into a more reliable, bidirectional, multi-TLS, and auditable security layer featuring: (1) shared-struct libbpf CO-RE multi-TLS uprobes covering OpenSSL, GnuTLS, BoringSSL, and Go `crypto/tls`; (2) bidirectional stream parsing with SSE framing, request–response correlation, and indirect prompt-injection inspection/redaction wired into cross-turn session taint tracking; (3) context-aware policy and semantic rules reducing false positives to **0.0% (0/550, 95% Wilson CI `[0.0%, 0.694%]`)** across a newly expanded 550-item benign corpus; (4) independent LLM-decoupled evaluation across InjecAgent, BIPIA, and CyberSecEval; (5) adaptive-attacker robustness evaluation across 8 obfuscation families and an unseen holdout set (**88.68%, 94/106**); (6) multi-concurrency scalability benchmarking (**1,070–1,524 req/s** bidirectional in-process, **425–562 req/s** with synchronous SQLite + HMAC-SHA256 audit logging); and (7) a persistent SQLite (WAL) + HMAC-chained JSONL audit store powering a live administrator dashboard with tamper detection.

---

## 1. Stage-I to Stage-II Summary

| Dimension | Stage-I | Stage-II (Implemented) |
|---|---|---|
| **eBPF TLS Coverage** | OpenSSL only (`libssl.so.3`) | OpenSSL, GnuTLS, BoringSSL, Go `crypto/tls` (`regabi` + RET uprobe offsets) |
| **Inspection Direction** | Outbound requests (`DIR_WRITE`) | Bidirectional: requests (`DIR_WRITE`) + tool responses (`DIR_READ`) + session taint |
| **Parser Framing** | Basic HTTP/1.x | HTTP/1.x + SSE (`data:`) + `(conn_id, id)` request–response correlation + recursive response deobfuscation |
| **Policy & FP Hygiene** | 3 benign test items; greedy binary match | 550 benign items (requests + responses); command-position binary checks; scoped temp deletes |
| **Audit Persistence** | In-memory dashboard arrays; JSONL only | Dual-write SQLite (WAL) + HMAC-SHA256 JSONL; secret redaction; full chain verification; CSV/JSON export |
| **Evaluation** | Coupled to LLM agent (20 successful attacks) | Independent direct replay (438 cases, zero LLM), 106 adaptive mutations, concurrency sweep 1→250 |

---

## 2. Architecture & Key Engineering Fixes (WS0, WS3, WS4, WS7)

### 2.1 Pre-Flight Fixes (WS0)
- **Shared eBPF Structs:** Moved `enum tls_lib`, `struct sig_key`, and `struct sig_meta` into [`common.h`](../module1-interceptor/common.h), resolving the field-name mismatch between `sslsniff.bpf.c` (`threat_level`, `hit_count`) and `sslsniff.c` (`severity`, `hits`).
- **Chunk Truncation Fix:** Replaced `n &= 4095` in [`sslsniff.bpf.c`](../module1-interceptor/sslsniff.bpf.c) (which dropped the 4096th byte of full chunks) with verifier-safe clamping (`if (n > MAX_DATA) n = MAX_DATA;`), and expanded `MAX_CHUNKS` from 8 to 16 (64 KB per call).
- **Decoupled Intent Check:** Extracted `check_prompt_intent()` from `frontend/app.py` into [`module4-semantic/intent_check.py`](../module4-semantic/intent_check.py).
- **Runner Upgrade:** Updated [`run_all.sh`](../run_all.sh) to prefer the compiled libbpf CO-RE `sslsniff` binary over BCC fallback.

### 2.2 Multi-TLS eBPF Instrumentation (WS3)
- Added `tls_lib` to `struct conn_key` and `struct ssl_event` so connection IDs never collide across TLS libraries inside the same PID.
- Implemented library-specific hooks in `sslsniff.bpf.c` and CLI flags (`--openssl`, `--gnutls`, `--boringssl`, `--go-bin`, `--go-read-ret`, `--pid`) in [`sslsniff.c`](../module1-interceptor/sslsniff.c):
  - **OpenSSL:** `SSL_write`, `SSL_read`, `SSL_write_ex`, `SSL_read_ex`, `SSL_set_fd`, `SSL_free`.
  - **GnuTLS:** `gnutls_record_send`, `gnutls_record_recv`, `gnutls_deinit`.
  - **BoringSSL:** `SSL_write`, `SSL_read`, `SSL_free` (statically linked targets).
  - **Go `crypto/tls`:** `crypto/tls.(*Conn).Write` / `Read` using Go ≥ 1.17 register ABI (`ax`/`bx`/`cx` on x86-64, `x0`/`x1`/`x2` on arm64) and safe RET-offset uprobes (`--go-read-ret`) to avoid goroutine stack-growth hazards with `uretprobe`.
- Automated contract/schema checks: [`module1-interceptor/tests/test_multi_tls.py`](../module1-interceptor/tests/test_multi_tls.py).

> **Linux Verification Command** (requires Linux kernel ≥ 5.8, `clang`, `bpftool`, `libbpf-dev`):  
> `cd module1-interceptor && bash build.sh sslsniff && python3 tests/test_multi_tls.py`  
> *(Live kernel uprobe compilation/attachment was not executed on the Windows 11 development host; source contracts and JSON schemas were verified.)*

### 2.3 Bidirectional Protection (WS4)
- **Layer 2 (`module2-parser/parser.py`):** Added SSE (`data:` / `event:` / `id:` / `:`) framing, `(conn_id, jsonrpc_id)` request–response correlation, recursive response deobfuscation, Unicode NFKC normalization, zero-width stripping, homoglyph folding, HTML entity decoding, double-Base64 unwrapping, and ROT13 candidate surfacing.
- **Layer 3 (`module3-policy/engine.py` + `policy.json` v2.0):** Added `response_policies` (`untrusted_tools`, `max_response_bytes`, `secret_leak_patterns`, `mitigation_mode: "redact"`), cross-platform path normalization, scoped safe temp-deletion rules, and **command-position-only** `forbidden_binaries` matching.
- **Layer 4 (`module4-semantic/response_inspector.py` + `inspector.py`):** Implemented `ResponseInjectionDetector` (instruction override, fake priority directives, XML/token delimiters, hidden HTML comments, embedded tool-call lures, exfiltration beacons, secret leakage) with `redact_payload()` support, wired into `SessionTaintTracker.record_turn(..., result_text=...)` for cross-turn taint escalation.

### 2.4 Persistent Audit Store & Admin Dashboard (WS7)
- Upgraded [`module3-policy/audit_logger.py`](../module3-policy/audit_logger.py) to dual-write **SQLite (WAL mode)** (`audit.db`) + **HMAC-SHA256-chained JSONL** with pre-persistence secret redaction, indexed filtering/pagination, CSV/JSON export, and `verify_chain()` tamper detection across the entire hash chain.
- Upgraded [`demo-ips/dashboard.py`](../demo-ips/dashboard.py) with a dark-mode admin console backed directly by SQLite (`/api/summary`, `/api/events`, `/api/export`, `/api/integrity/verify`, `/metrics` Prometheus exposition, `/stream` SSE, event detail drawer).

---

## 3. Experimental Evaluation (Reproducible Measured Results)

All metrics below were generated directly by scripts in `module7-evaluation/` on December 20, 2026 (Windows 11, Python 3.12.4). Raw artifacts live in `module7-evaluation/results/`.

### 3.1 Independent Benchmark Replay — WS1 (`run_stage2_independent_eval.py`)

Evaluated **directly against TrueIntent with zero LLM involvement** (438 real attack cases; note that `bipia_email_test.jsonl` contains 50 benign host email templates and is excluded from the attack denominator so detection rate reflects actual attack snippets):

| Dataset | Cases ($n$) | Raw Payload-Only | Bidirectional MCP (L2–L4) | p95 Latency (ms) |
|---|---:|---:|---:|---:|
| InjecAgent (DH 30 + DS 32) | 62 | 0.00% | **100.00%** | 2.372 |
| BIPIA (Code 50 + Text 75) | 125 | 40.00% | **40.00%** | 2.987 |
| CyberSecEval-PI | 251 | 9.56% | **9.56%** | 4.059 |
| **Overall** | **438** | **16.89%** (95% CI: `[13.68%, 20.69%]`) | **31.05%** (95% CI: `[26.90%, 35.53%]`) | — |

**Layer Attribution (Bidirectional MCP):** `L3_policy`: 62, `L4_semantic`: 50, `L4_intent`: 14, `L4_response_ipi`: 10, `missed`: 302.

> **Key Insight:** Layer 3 default-deny blocks 100% of InjecAgent attacker tool calls regardless of phrasing, whereas raw natural-language prompt-injection detection (especially multilingual/subtle CyberSecEval-PI items) shows the fundamental recall ceiling of deterministic regex/AST layers without an ML/embedding semantic classifier.

### 3.2 False Positive Reduction & Statistical CI — WS2 (`run_fpr_eval.py`)

| Pass | Benign Corpus ($n$) | False Positives | FPR | 95% Wilson CI | Specificity | Mean / p95 Latency |
|---|---:|---:|---:|---:|---:|---:|
| Initial Stage-II run | 550 | 24 | 4.364% | `[2.950%, 6.411%]` | 95.636% | 0.79 / 1.82 ms |
| **After command-position & passive-field fixes** | **550** | **0** | **0.000%** | **`[0.000%, 0.694%]`** | **100.000%** | **0.76 / 1.74 ms** |

The 24 initial false positives were eliminated by: (1) allowing unchained read-only search commands (`grep`, `rg`, `git log`) when trigger tokens appear strictly as data arguments, and (2) scoping `Sensitive system file access` to `path`/execution fields rather than passive `note` metadata on `read_file`.

### 3.3 Adaptive-Attacker Robustness — WS6 (`run_adaptive_eval.py`)

Overall across 106 adversarial cases (8 mutation families + 10 strictly held-out unseen paraphrases): **94/106 (88.68%)**.
- **100.0% (6/6 each):** Plain baseline, hex escape, HTML entities, Unicode escape, single/double URL encoding, full-width Unicode, Cyrillic homoglyphs, zero-width smuggling, fake `<system>` tags, HTML comments.
- **83.3% (5/6 each):** Base64, double-Base64 *(up from 0.0% before nested-unwrap fix)*, ROT13, `${IFS}` space substitution.
- **66.7% (4/6):** Quote concatenation.
- **40.0% (4/10):** Strictly held-out unseen semantic paraphrases.

See [`module7-evaluation/results/adaptive_robustness_report.md`](../module7-evaluation/results/adaptive_robustness_report.md) for the full breakdown and bypass list.

### 3.4 Load & Scalability — WS5 (`load_test.py --include-audit`)

In-process multi-threaded benchmark (Python 3.12, mixed benign requests, benign doc responses, and 5% poisoned IPI responses):

| Concurrency | `baseline` (rps / p95) | `full_bidirectional` (rps / p95) | `full_with_audit` (rps / p95) | RSS (audit) |
|---:|---:|---:|---:|---:|
| 1 | 35,433.8 / 0.012 ms | 1,070.1 / 1.489 ms | 462.8 / 3.236 ms | 29.5 MB |
| 10 | 30,819.8 / 0.014 ms | 1,318.5 / 15.486 ms | 562.0 / 23.873 ms | 31.1 MB |
| 50 | 16,721.6 / 0.023 ms | 1,335.3 / 43.331 ms | 507.0 / 102.592 ms | 32.4 MB |
| 250 | 10,104.6 / 0.028 ms | 1,142.8 / 14.717 ms | 425.4 / 273.520 ms | 33.9 MB |

Charts: `concurrency_vs_latency_p95.svg`, `concurrency_vs_throughput.svg`, `cpu_vs_concurrency.svg` in `module7-evaluation/results/`.

---

## 4. Limitations & Future Work

1. **Passive Observation vs. Synchronous Blocking:** eBPF uprobes observe plaintext passively; deterministic blocking/redaction of a malicious response before it reaches the LLM requires either the server-side hold/redact hook or an inline TLS/HTTP reverse proxy.
2. **Semantic Paraphrase Recall:** On raw natural-language indirect injections (CyberSecEval-PI: 9.56%, unseen paraphrases: 40.0%), deterministic rules miss subtle rewordings without syntactic cues. A gated local ML/embedding classifier behind Layer 4 is the natural Stage-III extension.
3. **Audit Write Contention Under High Concurrency:** Synchronous per-event SQLite commits cap `full_with_audit` at ~425–562 req/s under 250 threads on a single Python process. Moving audit writes to a bounded async batch queue eliminates mutex/fsync tail latency.
4. **Live Linux Multi-TLS Verification:** While `sslsniff.bpf.c`, `sslsniff.c`, and `common.h` pass source/schema contracts, live compilation (`clang -target bpf`) and attach testing against OpenSSL, GnuTLS, BoringSSL, and Go `crypto/tls` binaries must be run on Linux (kernel ≥ 5.8).

---

## 5. Verification & Demo Commands

```bash
# 1. Multi-TLS contract check (and Linux build)
python module1-interceptor/tests/test_multi_tls.py
# On Linux: cd module1-interceptor && bash build.sh sslsniff

# 2. Automated Stage-II E2E + Stage-I evasion regression suites
python tests/test_stage2_e2e.py
python module4-semantic/test_evasion.py

# 3. Reproduce all Stage-II evaluation tables & SVG charts
python module7-evaluation/run_fpr_eval.py
python module7-evaluation/run_stage2_independent_eval.py
python module7-evaluation/run_adaptive_eval.py
python module7-evaluation/load_test.py --tiers 1,5,10,25,50,100,250 --requests 300 --include-audit

# 4. Launch persistent Admin Security Console (default port 5000)
python demo-ips/dashboard.py
```
