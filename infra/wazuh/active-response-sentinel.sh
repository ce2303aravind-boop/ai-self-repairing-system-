#!/usr/bin/env bash
# Wazuh Active Response script (place in /var/ossec/active-response/bin/active-response-sentinel.sh)
set -euo pipefail

read -r INPUT_JSON || true
SRC_IP=$(echo "$INPUT_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('parameters',{}).get('alert',{}).get('data',{}).get('srcip',''))" 2>/dev/null || true)

if [[ -n "${SRC_IP:-}" ]]; then
  curl -fsS -X POST "http://127.0.0.1:8001/admin/block-ip" \
    -H "Content-Type: application/json" \
    -d "{\"ip\":\"${SRC_IP}\",\"reason\":\"Wazuh Active Response\"}" >/dev/null || true
fi
