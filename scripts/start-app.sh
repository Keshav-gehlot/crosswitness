#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

PYTHON=${PYTHON:-python3}
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  PYTHON=python
fi

if [ ! -x .venv/bin/python ]; then
  "$PYTHON" -m venv .venv
fi

if ! .venv/bin/python -c 'import crosswitness_app, fastapi, sqlalchemy, botocore' >/dev/null 2>&1; then
  .venv/bin/python -m pip install -e '.[app]'
fi

export CW_REPO_ROOT="$ROOT"
exec .venv/bin/python -m crosswitness_app --host "${CW_HOST:-127.0.0.1}" --port "${CW_PORT:-8000}"
