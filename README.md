<p align="center">
  <img src="wolfgate-logo.svg" alt="WolfGate logo" width="160" />
</p>

# WolfGate

WolfGate is an offline-first security scanner CLI written in Rust, Bash, and YAML. It scans repositories, APIs, databases, containers, dependencies, secrets, and CI/CD workflows without cloud AI API keys or code uploads.

## What It Checks

- **Secrets:** Known key prefixes (cloud, AI, package registry, and Git providers), high-entropy strings, and private key headers. Output always masks secret values (e.g. `AKIA****XY`).
- **Docker and `.env`:** Root `USER`, `:latest` base images, `ADD` URLs, and committed `.env` files with values.
- **Infrastructure as Code (IaC):** Docker Compose `privileged: true`, `network_mode: host`, and `docker.sock` mounts (`IAC-001`), Kubernetes `privileged`, `runAsUser: 0`, `hostNetwork`, `hostPID`, and wildcard RBAC rules (`IAC-002`), plus Terraform `.tf` public S3 ACLs, `storage_encrypted = false` (`IAC-003`), and `0.0.0.0/0` ingress on SSH/RDP/DB ports (`IAC-004`).
- **API and session security:** Plain `http://` endpoints, disabled TLS checks, permissive CORS, missing rate limits or timeouts, weak JWT settings, missing cookie flags (`HttpOnly`, `Secure`, `SameSite`), tokens in URLs or logs, and unguarded Express, FastAPI, Flask, Next.js App Router, Rails, Go (`gin`/`echo`/`chi`), and Laravel routes (`AUTH-004` scans each route file locally and does not trace external Next.js `middleware.ts` guards; use `// wolfgate:ignore AUTH-004` when auth is enforced externally).
- **Database configs and SQL:** Missing TLS (`sslmode=require`), publicly bound ports, default credentials, broad grants or missing RLS, string-interpolated SQL, and missing query timeouts or pool caps.
- **Dependencies:** Offline lockfile checks (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `poetry.lock`, `uv.lock`, `go.sum`, `pnpm-lock.yaml`, `yarn.lock`, `Gemfile.lock`, `composer.lock`, `gradle.lockfile`, `packages.lock.json`) with lazy per-ecosystem OSV JSON cache loading.
- **GitHub Actions & GitLab CI:** GitHub Actions attack-path chains (`pull_request_target`), untrusted `${{ github.event.* }}` interpolation in `run:` blocks, unpinned actions, broad `permissions:`, `curl | bash`, and inline secret echoes (`GHA-001`..`006`), plus GitLab CI `.gitlab-ci.yml` unpinned images, `curl | bash`, echoed secrets, and untrusted MR/commit variables (`GLCI-001`..`004`).
- **Dangerous code sinks:** Command injection, unsafe eval/deserialization, unescaped HTML/XSS sinks, and broken ciphers (ECB, RC4, DES, `createCipher`) across JS/TS, Python, Go, Rust, Java, PHP, Ruby, and C#.

## Rules

- Runs locally with zero cloud LLM API keys.
- Never sends source code or secrets off the machine.
- Defensive and non-destructive only. Optional live checks target authorized staging URLs with read-only requests.

## Usage

```bash
wolfgate scan .
wolfgate scan . --format json --output report.json
wolfgate scan . --format sarif --output wolfgate.sarif
wolfgate scan . --baseline .wolfgate-baseline.json --fail-on high
wolfgate scan . --category db --skip-rule DB-001
wolfgate scan . --format github
wolfgate scan . --format markdown
wolfgate scan . --staged
wolfgate scan . --diff origin/main
wolfgate ci . --format sarif --output ci.sarif
wolfgate db update
wolfgate baseline save . --exclude "tests/fixtures/**"
wolfgate probe https://staging.example.com --authorized --expect-auth
wolfgate rules list
```

To ignore an intentional finding, add a comment containing `wolfgate:ignore <RULE-ID>` on the
finding's line or on a comment-only line immediately before it. A trailing comment applies only
to its own line. Multiple rule IDs may follow the directive, separated by spaces or commas.
`--skip-rule` skips rule IDs for one `scan`, `--category` keeps only matching categories, and
`.wolfgate.toml` `ignore_rules = ["SEC-001"]` skips rules in every scan command.
`--format github` emits escaped workflow commands for inline annotations. GitHub caps annotation
display at 10 errors and 10 warnings per step, so large reports may be truncated in the PR view.
`--format markdown` prints a summary table for `$GITHUB_STEP_SUMMARY` or PR comments.

### Automation Scripts

```bash
./scripts/install-hooks.sh         # Install Git pre-commit hook for staged files
./scripts/run-ci-local.sh -n       # Dry-run GitHub Actions locally via Docker + act (dummy secrets only)
./scripts/package-release.sh v0.1.0 x86_64-unknown-linux-gnu dist
```

Pushing a `v*` git tag runs `.github/workflows/release.yml`, which builds Linux (`x86_64`), macOS (`aarch64` and `x86_64`), and Windows (`x86_64`) release archives with a verified `SHA256SUMS.txt` file attached to the GitHub Release.

### Reusable GitHub Action

Use `action.yml` in a workflow (pin the action to a full 40-character commit SHA and set a pinned `version` tag):

```yaml
- name: Run WolfGate
  uses: AyoubElleuch/WolfGate@<40-char-commit-sha>
  with:
    version: v0.1.0
    format: github
    fail-on: high
    exclude: |
      tests/fixtures/**
```

The action downloads the matching release archive, verifies its SHA-256 checksum against `SHA256SUMS.txt`, and runs `wolfgate scan`. Optional inputs: `path`, `baseline`, and `output`.

### `pre-commit` Framework

With `wolfgate` installed on `PATH`, add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/AyoubElleuch/WolfGate
    rev: v0.1.0
    hooks:
      - id: wolfgate
```

### Exit Codes

- `0` — Clean (no findings at or above `--fail-on`, default `high`).
- `1` — Findings at or above `--fail-on`.
- `2` — Runtime, config, or argument error.

## Use with an AI Coding Agent

Copy and paste this prompt into your AI coding agent or CLI harness to install WolfGate, scan the current repository locally, and review findings without exposing raw secrets:

```text
Install and run WolfGate locally against this repository:
1. Check if `wolfgate` is on PATH. If not, install it from source with:
   `cargo install --git https://github.com/AyoubElleuch/WolfGate.git`
2. Run `wolfgate scan . --fail-on high` in the terminal (add `--exclude` for any intentional test fixtures).
3. Summarize the findings by severity with file paths, line numbers, risk explanation, and concrete fixes.
4. Keep all secrets masked as printed by WolfGate—never read or echo raw credential values.
5. Do not upload code or secrets to any external service.
```

## Status

Phases 1–3.5 are complete (core scanners, offline CI/CD engine, baseline diff, SARIF 2.1.0, GitHub annotations/Markdown, inline ignore directives, multi-language code sinks, Docker Compose/Kubernetes/Terraform IaC, extended lockfile support, git-aware `--diff`/`--staged` scanning, hooks, local Docker/act dry-run, local OSV updater, and optional read-only live URL probe). Phase 4 extensibility and Phase 5 real-world benchmarking are next.

## License

MIT. See [LICENSE](LICENSE).
