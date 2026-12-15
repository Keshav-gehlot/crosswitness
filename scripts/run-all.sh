#!/usr/bin/env bash
# Runs the CROSSWITNESS pipeline end to end on synthetic data and writes logs to ../logs/<timestamp>/.
# Nothing here creates or mutates cloud resources: the collector runs without --execute (dry run), and
# any AWS identity check is read-only (optional if AWS CLI / profile is not configured).
# Usage: bash scripts/run-all.sh
set -uo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
WORKSPACE=$(CDPATH= cd -- "$REPO/.." && pwd)
STAMP=$(date -u +"%Y-%m-%d_%H%M%S")
LOGS="$WORKSPACE/logs/$STAMP"
RUN="$REPO/run/$STAMP"
mkdir -p "$LOGS" "$RUN"

if [ -x "$REPO/.venv/bin/python" ]; then
  PY="$REPO/.venv/bin/python"
elif [ -x "$REPO/.venv/Scripts/python.exe" ]; then
  PY="$REPO/.venv/Scripts/python.exe"
else
  echo "error: virtual environment not found at $REPO/.venv (run ../run.sh app or install first)" >&2
  exit 1
fi

cd "$REPO"
export PYTHONIOENCODING=utf-8
SUMMARY="$LOGS/SUMMARY.txt"
printf 'CROSSWITNESS run %s  commit %s  branch %s\n' \
  "$STAMP" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)" | tee "$SUMMARY"

step() {
  local name=$1
  shift
  local file="$LOGS/$name.log"
  local t0 t1
  t0=$(date +%s)
  echo "=== $name started $(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$file"
  "$@" >>"$file" 2>&1
  local code=$?
  t1=$(date +%s)
  echo "=== exit $code took $((t1 - t0)) s" >>"$file"
  printf '%-22s exit %s\n' "$name" "$code" | tee -a "$SUMMARY"
}

check_env() {
  "$PY" --version
  "$PY" -m pip show crosswitness
  command -v terraform >/dev/null 2>&1 && terraform version || echo "terraform not installed"
  command -v aws >/dev/null 2>&1 && aws --version || echo "aws CLI not installed"
}

check_collect_dryrun() {
  local planned_t0
  planned_t0=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  "$PY" -m crosswitness.collect check "$RUN/S2-A-001.json"
  "$PY" -m crosswitness.collect markers "$RUN/S2-A-001.json" --planned-t0 "$planned_t0"
}

check_tf() {
  local dir=$1
  if ! command -v terraform >/dev/null 2>&1; then
    echo "terraform not installed; skipped $dir"
    return 0
  fi
  (cd "$REPO/$dir" && terraform fmt -check -recursive && terraform validate -no-color)
}

step "01-environment"     check_env
step "02-tests"           "$PY" -m pytest -v --junitxml "$LOGS/tests-junit.xml"
step "03-evaluate-synth"  "$PY" -m crosswitness.evaluate synth "$RUN/results"
step "04-evaluate-run"    "$PY" -m crosswitness.evaluate run "$RUN/results" "$RUN/out"
step "05-console-build"   "$PY" -m crosswitness.console build "$RUN/results" "$RUN/console.html"
step "06-collect-init"    "$PY" -m crosswitness.collect init "$RUN/S2-A-001.json"
step "07-collect-dryrun"  check_collect_dryrun
step "08-campaign-size"   "$PY" "$REPO/scripts/campaign_size.py"
step "09-terraform-aws"   check_tf "infra/aws"
step "10-terraform-azure" check_tf "infra/azure"

echo "logs: $LOGS  outputs: $RUN"
