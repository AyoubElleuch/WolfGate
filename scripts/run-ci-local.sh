#!/usr/bin/env bash
# Runs GitHub Actions workflows locally inside Docker using nektos/act with dummy secrets only.
set -euo pipefail

EVENT="push"
WORKFLOW=""
JOB=""
DRY_RUN=0
RUNNER_IMAGE="${WOLFGATE_ACT_IMAGE:-catthehacker/ubuntu:act-latest}"

usage() {
  cat <<'EOF'
Usage: scripts/run-ci-local.sh [OPTIONS]

Run GitHub Actions workflows locally in a Docker sandbox via `act` using dummy secrets only.

Options:
  -w, --workflow FILE   Workflow file to run (default: .github/workflows/ci.yml if present)
  -e, --event EVENT     GitHub event name (default: push)
  -j, --job JOB         Run only a specific job ID
  -n, --dry-run         Validate workflow graph with `act -n` without executing containers
  --image IMAGE         Runner Docker image for ubuntu-latest (default: catthehacker/ubuntu:act-latest)
  -h, --help            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -w|--workflow)
      [ "$#" -ge 2 ] || { echo "wolfgate: error: --workflow requires a file path." >&2; exit 2; }
      WORKFLOW="$2"
      shift 2
      ;;
    -e|--event)
      [ "$#" -ge 2 ] || { echo "wolfgate: error: --event requires a value." >&2; exit 2; }
      EVENT="$2"
      shift 2
      ;;
    -j|--job)
      [ "$#" -ge 2 ] || { echo "wolfgate: error: --job requires a job ID." >&2; exit 2; }
      JOB="$2"
      shift 2
      ;;
    -n|--dry-run)
      DRY_RUN=1
      shift
      ;;
    --image)
      [ "$#" -ge 2 ] || { echo "wolfgate: error: --image requires an image name." >&2; exit 2; }
      RUNNER_IMAGE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "wolfgate: error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ ! -d ".github/workflows" ]; then
  echo "wolfgate: error: .github/workflows directory not found in $(pwd)." >&2
  exit 2
fi

if [ -z "$WORKFLOW" ] && [ -f ".github/workflows/ci.yml" ]; then
  WORKFLOW=".github/workflows/ci.yml"
fi

if [ -n "$WORKFLOW" ] && [ ! -f "$WORKFLOW" ]; then
  echo "wolfgate: error: workflow file not found: $WORKFLOW" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "wolfgate: error: 'docker' is not installed." >&2
  echo "wolfgate: install Docker Desktop or Docker Engine: https://docs.docker.com/get-docker/" >&2
  exit 2
fi

if ! docker info >/dev/null 2>&1; then
  echo "wolfgate: error: Docker daemon is not running or not reachable." >&2
  echo "wolfgate: start Docker and re-run this script." >&2
  exit 2
fi

if ! command -v act >/dev/null 2>&1; then
  echo "wolfgate: error: 'act' (nektos/act) is not installed." >&2
  echo "wolfgate: install via 'brew install act', 'winget install nektos.act', or https://nektosact.com" >&2
  exit 2
fi

DUMMY_SECRETS_FILE="$(mktemp)"
chmod 600 "$DUMMY_SECRETS_FILE"
trap 'rm -f "$DUMMY_SECRETS_FILE"' EXIT

# Populate harmless placeholder values only; never read or pass real host secrets.
{
  echo "GITHUB_TOKEN=dummy_local_token_not_valid"
  echo "OPENROUTER_API_KEY="
} >"$DUMMY_SECRETS_FILE"

collect_workflow_files() {
  if [ -n "$WORKFLOW" ]; then
    printf '%s\n' "$WORKFLOW"
  else
    find .github/workflows -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) | sort
  fi
}

while IFS= read -r wf_file; do
  [ -f "$wf_file" ] || continue
  while IFS= read -r secret_name; do
    [ -n "$secret_name" ] || continue
    case "$secret_name" in
      GITHUB_TOKEN|OPENROUTER_API_KEY) continue ;;
    esac
    if ! grep -q "^${secret_name}=" "$DUMMY_SECRETS_FILE"; then
      echo "${secret_name}=dummy_local_value_not_valid" >>"$DUMMY_SECRETS_FILE"
    fi
  done < <(grep -oE 'secrets\.[A-Za-z_][A-Za-z0-9_]*' "$wf_file" 2>/dev/null | sed 's/^secrets\.//' | sort -u || true)
done < <(collect_workflow_files)

ACT_ARGS=(
  "$EVENT"
  --secret-file "$DUMMY_SECRETS_FILE"
  -P "ubuntu-latest=${RUNNER_IMAGE}"
  --env "CI=true"
)

if [ -n "$WORKFLOW" ]; then
  ACT_ARGS+=(-W "$WORKFLOW")
fi
if [ -n "$JOB" ]; then
  ACT_ARGS+=(-j "$JOB")
fi
if [ "$DRY_RUN" -eq 1 ]; then
  ACT_ARGS+=(-n)
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "wolfgate: running local CI dry-run via act + Docker (dummy secrets only)..."
else
  echo "wolfgate: running local CI via act + Docker (dummy secrets only)..."
fi
act "${ACT_ARGS[@]}"
