#!/bin/bash
cd "$(dirname "$0")" || exit 1

echo "============================================"
echo " 내 비밀번호 저장소  (http://127.0.0.1:8792)"
echo " 이 창을 닫거나 Ctrl+C 를 누르면 꺼집니다"
echo "============================================"
echo ""

if command -v python3 >/dev/null 2>&1; then
  python3 server.py
  exit 0
fi

if command -v python >/dev/null 2>&1; then
  python server.py
  exit 0
fi

echo ""
echo "[안내] python3 를 찾지 못했습니다."
echo "  - macOS: https://www.python.org/downloads/macos/ 에서 Python 3 설치"
echo "  - 또는 터미널에서: xcode-select --install"
echo ""
read -r -p "엔터를 누르면 창이 닫힙니다..."
