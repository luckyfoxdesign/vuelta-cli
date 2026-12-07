#!/usr/bin/env bash
# Single executable gate for this repo.
# Runs the gates in order and exits non-zero on the first failure.
# A task in this repo stops on this exit code, not on a judgement about the code.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Docker-only, per CLAUDE.md. Required gates must be set; optional gates may stay empty and are skipped.
LINT_CMD="docker compose --env-file /dev/null run --rm lint"                        # required: golangci-lint
TEST_CMD="docker compose --env-file /dev/null run --rm --build --quiet-build test"  # required: go test ./...
TYPECHECK_CMD=""  # optional: none, go test compiles every package
BUILD_CMD=""      # optional: none, cross-builds stay in make build

run_gate() {
  local name="$1" cmd="$2" required="$3"

  if [[ -z "$cmd" ]]; then
    if [[ "$required" == "required" ]]; then
      echo "FAIL: gate '$name' is not configured in scripts/verify.sh" >&2
      exit 1
    fi
    echo "SKIP: $name (not configured)"
    return 0
  fi

  echo "=== $name ==="
  if ! eval "$cmd"; then
    echo "FAIL: gate '$name' failed: $cmd" >&2
    exit 1
  fi
}

run_gate lint      "$LINT_CMD"      required
run_gate test      "$TEST_CMD"      required
run_gate typecheck "$TYPECHECK_CMD" optional
run_gate build     "$BUILD_CMD"     optional

echo "OK: all configured gates passed"
