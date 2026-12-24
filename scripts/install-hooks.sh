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

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

STAGED_COUNT=0
while IFS= read -r -d '' file; do
  # Skip submodules, symlinks, and non-blob entries.
  obj_type="$(git cat-file -t ":${file}" 2>/dev/null || true)"
  if [ "$obj_type" != "blob" ]; then
    continue
  fi
  mode="$(git ls-files --stage -- "$file" | awk 'NR==1 {print $1}')"
  if [ "$mode" = "120000" ] || [ "$mode" = "160000" ]; then
    continue
  fi

  dest="${TMP_DIR}/${file}"
  mkdir -p "$(dirname "$dest")"
  git show ":${file}" >"$dest"
  STAGED_COUNT=$((STAGED_COUNT + 1))
done < <(git diff --cached --name-only -z --diff-filter=ACMR)

if [ "$STAGED_COUNT" -eq 0 ]; then
  exit 0
fi

# Preserve repo config if present so exclude globs apply to staged scans.
if [ -f "${REPO_ROOT}/.wolfgate.toml" ] && [ ! -f "${TMP_DIR}/.wolfgate.toml" ]; then
  cp "${REPO_ROOT}/.wolfgate.toml" "${TMP_DIR}/.wolfgate.toml"
fi

SCAN_ARGS=(scan . --fail-on "${WOLFGATE_FAIL_ON:-high}")
if [ -f "${REPO_ROOT}/.wolfgate-baseline.json" ]; then
  SCAN_ARGS+=(--baseline "${REPO_ROOT}/.wolfgate-baseline.json")
fi

(cd "$TMP_DIR" && "$WOLFGATE_BIN" "${SCAN_ARGS[@]}")
EOF

chmod +x "$HOOK_PATH"
echo "wolfgate: installed pre-commit hook at ${HOOK_PATH}"
