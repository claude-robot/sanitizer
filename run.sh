#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
VENV_DIR=".venv"

# Create venv if missing
if [[ ! -d "$VENV_DIR" ]]; then
  echo "Creating virtual environment in $VENV_DIR ..."
  "$PYTHON" -m venv "$VENV_DIR"
fi

# Activate and ensure deps
source "$VENV_DIR/bin/activate"
pip install -q -r requirements.txt

# Run app on 5555 and open browser
echo "Starting Sanitizer on http://127.0.0.1:5555"
open "http://127.0.0.1:5555" 2>/dev/null || xdg-open "http://127.0.0.1:5555" 2>/dev/null || true
exec "$PYTHON" app.py
