#!/usr/bin/env bash
# Installs a WolfGate Git pre-commit hook that scans staged files before commit.
set -euo pipefail

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "wolfgate: error: not inside a Git repository." >&2
  exit 2
fi

HOOKS_DIR="$(git rev-parse --git-path hooks)"
HOOK_PATH="${HOOKS_DIR}/pre-commit"
MARKER="# wolfgate-pre-commit-hook"

mkdir -p "$HOOKS_DIR"

if [ -e "$HOOK_PATH" ] && ! grep -qF "$MARKER" "$HOOK_PATH"; then
  BACKUP_PATH="${HOOK_PATH}.bak"
  cp "$HOOK_PATH" "$BACKUP_PATH"
  echo "wolfgate: backed up existing pre-commit hook to ${BACKUP_PATH}"
fi

cat >"$HOOK_PATH" <<'EOF'
#!/usr/bin/env bash
# wolfgate-pre-commit-hook
# Scans staged file contents with WolfGate before allowing a commit.
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"

find_wolfgate() {
  if command -v wolfgate >/dev/null 2>&1; then
    command -v wolfgate
    return 0
  fi
  if [ -x "${REPO_ROOT}/target/release/wolfgate" ]; then
    echo "${REPO_ROOT}/target/release/wolfgate"
    return 0
  fi
  if [ -x "${REPO_ROOT}/target/debug/wolfgate" ]; then
    echo "${REPO_ROOT}/target/debug/wolfgate"
    return 0
  fi
  return 1
}

if ! WOLFGATE_BIN="$(find_wolfgate)"; then
  echo "wolfgate: binary not found in PATH or target/." >&2
  echo "wolfgate: run 'cargo build --release' or bypass once with 'git commit --no-verify'." >&2
  exit 1
fi

SCAN_ARGS=(scan "$REPO_ROOT" --staged --fail-on "${WOLFGATE_FAIL_ON:-high}")
if [ -f "${REPO_ROOT}/.wolfgate-baseline.json" ]; then
  SCAN_ARGS+=(--baseline "${REPO_ROOT}/.wolfgate-baseline.json")
fi

"$WOLFGATE_BIN" "${SCAN_ARGS[@]}"
EOF

chmod +x "$HOOK_PATH"
echo "wolfgate: installed pre-commit hook at ${HOOK_PATH}"
