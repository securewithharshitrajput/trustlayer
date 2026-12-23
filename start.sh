#!/usr/bin/env bash
# One command to set up (first time) and start the TrustLayer demo.
set -e
cd "$(dirname "$0")"
if ! .venv/bin/python -c "import cryptography" 2>/dev/null; then
  echo "Setting up (first run only)..."
  rm -rf .venv
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi
exec .venv/bin/python run.py --open "$@"
