#!/bin/bash

# TrueIntent Stage-II: End-to-End Runner

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Check and escalate to sudo ONCE at startup so eBPF kernel uprobes can attach
if [ "$EUID" -ne 0 ]; then
    echo "=========================================================="
    echo "  TrueIntent Stage-II: eBPF-Driven MCP Security Firewall"
    echo "=========================================================="
    echo "[*] Attaching eBPF uprobes requires root privileges."
    echo "[*] Authenticating sudo (prompted ONLY ONCE at startup)..."
    exec sudo -E bash "$0" "$@"
fi

echo "=========================================================="
echo "  TrueIntent Stage-II: Bidirectional Multi-TLS MCP Firewall"
echo "=========================================================="
echo ""

# WS0/WS3: Prefer compiled libbpf CO-RE multi-TLS binary over BCC fallback
if [ -x "$PROJECT_DIR/module1-interceptor/sslsniff" ]; then
    SNIFFER_CMD="$PROJECT_DIR/module1-interceptor/sslsniff"
    [ -n "${TRUEINTENT_BORINGSSL_PATH:-}" ] && SNIFFER_CMD="$SNIFFER_CMD --boringssl $TRUEINTENT_BORINGSSL_PATH"
    [ -n "${TRUEINTENT_GO_BIN:-}" ] && SNIFFER_CMD="$SNIFFER_CMD --go-bin $TRUEINTENT_GO_BIN"
    [ -n "${TRUEINTENT_GO_READ_RET:-}" ] && SNIFFER_CMD="$SNIFFER_CMD --go-read-ret $TRUEINTENT_GO_READ_RET"
    echo "[+] Linux libbpf CO-RE Multi-TLS Engine Active: $SNIFFER_CMD"
elif python3 -c "import bcc" 2>/dev/null; then
    SNIFFER_CMD="python3 -u module1-interceptor/sniff_bcc_simple.py"
    echo "[+] Linux Kernel eBPF BCC Engine Active (fallback): libssl.so"
else
    SNIFFER_CMD="python3 -u module1-interceptor/sniff.py"
    echo "[*] Using TLS stream interception bridge (sniff.py)"
fi

echo "[*] Project Directory: $PROJECT_DIR"
echo "[*] Starting Local TLS MCP Server..."
cd "$PROJECT_DIR/demo-ips"
python3 server.py &
MCP_PID=$!

sleep 1

echo "[*] Starting Stage-II Admin Security Dashboard (http://127.0.0.1:5000)..."
cd "$PROJECT_DIR/demo-ips"
python3 dashboard.py &
DASH_PID=$!

sleep 1

echo "[*] Starting Bidirectional 4-Layer Inspection Pipeline..."
cd "$PROJECT_DIR"
$SNIFFER_CMD 2>&1 | \
  python3 -u module2-parser/parser.py 2>&1 | \
  python3 -u module3-policy/engine.py 2>&1 | \
  python3 -u module4-semantic/inspector.py &
PIPELINE_PID=$!

sleep 1

echo "[*] Starting Live Flow Visualizer (http://127.0.0.1:8080)..."
cd "$PROJECT_DIR"
python3 frontend/app.py &
FRONTEND_PID=$!

echo -e "\n[+] SUCCESS: All TrueIntent Stage-II components are running!"
echo "[+] Interactive Visualizer:      http://127.0.0.1:8080"
echo "[+] Persistent Admin Dashboard:  http://127.0.0.1:5000"
echo "[+] Secure MCP Server:           https://127.0.0.1:8443/mcp"
echo "[+] Out-of-Band IPS Control:     http://127.0.0.1:8444/ips-control"
echo "[+] Press Ctrl+C to safely shut down.\n"

trap "echo -e '\n[*] Shutting down TrueIntent...'; kill $MCP_PID $DASH_PID $PIPELINE_PID $FRONTEND_PID 2>/dev/null; sudo pkill -f sslsniff 2>/dev/null; sudo pkill -f sniff_bcc_simple.py 2>/dev/null; sudo pkill -f parser.py 2>/dev/null; sudo pkill -f engine.py 2>/dev/null; sudo pkill -f inspector.py 2>/dev/null; sudo pkill -f 'frontend/app.py' 2>/dev/null; exit" SIGINT SIGTERM
wait
