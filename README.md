<div align="center">

<img src="wolfgate-logo.svg" alt="WolfGate logo" width="140" />

# WolfGate

**Fast, offline-first security scanner CLI for code, secrets, containers, IaC, dependencies, and CI/CD pipelines.**

Runs locally with no cloud AI API keys or source-code uploads, and masks secrets in every output format.

[![Release](https://img.shields.io/github/v/release/AyoubElleuch/WolfGate?display_name=tag)](https://github.com/AyoubElleuch/WolfGate/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](Cargo.toml)

[Quick Start](#quick-start) · [AI Agent Prompt](#use-with-an-ai-coding-agent) · [What It Checks](#what-it-checks) · [Benchmarks](#public-benchmark-results) · [CI & Hooks](#ci-github-action--pre-commit)

</div>

---

<p align="center">
  <img src="docs/images/wolfgate-scan-findings.png" alt="WolfGate terminal scan output with masked secrets and severity breakdown" width="820" />
</p>

<details>
<summary>View clean scan output</summary>
<p align="center">
  <img src="docs/images/wolfgate-scan-clean.png" alt="WolfGate clean repository scan output" width="820" />
</p>
</details>

---

## Why WolfGate

- **Runs 100% locally:** Written in Rust with deterministic graph, taint, regex, entropy, and lockfile engines. No cloud LLM API keys or telemetry.
- **Masks secrets everywhere:** Terminal, JSON, SARIF, Markdown, GitHub annotations, and Git history output redact matched credentials (e.g. `AKIA****XY`, `v99x****jH`).
- **Single binary:** Scans source code, Git history, staged index blobs, Dockerfiles, Compose, Kubernetes, Terraform, 12 lockfile formats, GitHub Actions, and GitLab CI.
- **Defensive and non-destructive:** Static analysis by default; optional live URL probing (`wolfgate probe`) is read-only and requires `--authorized`.

---

## Quick Start

### Install

**Option 1 — Prebuilt binary (Linux, macOS, Windows):**  
Download the archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/AyoubElleuch/WolfGate/releases).

**Option 2 — Build from source with Cargo:**
```bash
cargo install --git https://github.com/AyoubElleuch/WolfGate.git
```

### Run your first scan

```bash
# Scan the current repository
wolfgate scan .

# Scan only files staged in the Git index (ignores unstaged edits)
wolfgate scan . --staged

# Scan only files changed since origin/main
wolfgate scan . --diff origin/main

# Scan Git commit history offline for leaked secrets
wolfgate history . --depth 200
```

---

## Use with an AI Coding Agent

Copy and paste the prompt below into any AI coding agent (Claude Code, Cursor, Codex, Antigravity, Gemini CLI, etc.). It installs WolfGate if needed, runs a local scan in your terminal, **critically verifies every finding against the real code**, filters out false positives, and fixes only confirmed true positives.

```text
Run a local security audit of this repository using WolfGate and verify every finding before making changes:

1. Check if `wolfgate` is installed on PATH. If not, install it from source with:
   `cargo install --git https://github.com/AyoubElleuch/WolfGate.git`
2. Run `wolfgate scan . --fail-on high` in the terminal (and `wolfgate history . --depth 100` if this is a Git repo). Show me the masked terminal summary.
3. For every reported finding, open the referenced file and inspect the surrounding code, auth middleware, config, and call sites before taking any action.
4. Classify each finding as:
   - TRUE POSITIVE: real, reachable security risk in this codebase. Explain why it matters.
   - FALSE POSITIVE: safe pattern, test fixture, dead code, or mitigated externally. Explain why it is safe.
5. Do NOT edit code for false positives. Fix ONLY confirmed true positives with minimal, idiomatic changes. For intentional safe exceptions, ask me before adding a `wolfgate:ignore <RULE-ID>` comment.
6. Re-run `wolfgate scan .` and the project's existing tests after fixing true positives, and report a final table of Fixed True Positives vs. Ignored False Positives.
7. Keep all secrets masked as printed by WolfGate—never echo raw credentials or upload code off-machine.
```

---

## What It Checks

| Category | Rule IDs | Highlights |
| :--- | :--- | :--- |
| **Secrets & History** | `SEC-001`..`003` | Cloud, AI, Git, and registry key prefixes, high-entropy quoted & config/Dockerfile unquoted assignments, PEM private keys, and offline Git commit history (`wolfgate history`) |
| **CI/CD Pipelines** | `GHA-001`..`008`, `GLCI-001`..`004` | `pull_request_target` and `workflow_run` attack-path graphs (`petgraph`), untrusted `${{ github.event.* }}` shell & `github-script` taint, unpinned actions/`docker://` images/reusable workflows, composite `action.yml` checks, broad `permissions:`, `curl \| bash`, inline secret echoes, and GitLab CI checks |
| **API & Auth** | `API-001`..`003`, `AUTH-001`..`004` | Plain `http://` endpoints, disabled TLS checks, wildcard CORS, weak JWTs, insecure cookie flags, tokens in URLs/logs, and unguarded Express, FastAPI, Flask, Next.js App Router, Rails, Go (`gin`/`echo`/`chi`), and Laravel routes |
| **Database & SQL** | `DB-001`..`005` | Missing DB TLS (`sslmode=require`), publicly bound DB ports, admin roles, missing RLS / `GRANT ALL`, string-built or interpolated SQL (`+`, `%`, `.format()`, `fmt.Sprintf`, `$var`, `#{...}`, template literals, f-strings, `format!`), and disabled timeouts/pool caps |
| **Code Sinks** | `CODE-001`..`007` | Command injection, unsafe `eval`/deserialization (`yaml.load`, `pickle`, `unserialize`), XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`) with same-file input-flow triage (`CODE-001`..`003` skip static literals and annotate tainted user inputs), broken ciphers (ECB, RC4, DES), and taint-gated SSRF (`CODE-005`), path traversal (`CODE-006`), and open redirect (`CODE-007`) sinks across JS/TS, Python, Go, Rust, Java, PHP, Ruby, and C# |
| **Docker & IaC** | `DOC-001`..`006`, `IAC-001`..`006` | Root `USER`, `:latest` base images, `ADD` URLs, committed `.env` files, `RUN` pipe-to-shell, `COPY .` exposing `.env`/`.git` without `.dockerignore`, Compose `privileged`/`docker.sock`/`cap_add`/`security_opt`/`pid: host`/`ipc: host`, Kubernetes `runAsUser: 0`/wildcard RBAC/`allowPrivilegeEscalation`/capabilities/`hostIPC`, Terraform public S3, unencrypted storage, and `0.0.0.0/0` SSH/RDP/DB ingress |
| **Dependencies & Supply Chain** | `OSV-*`, `PKG-001`..`002` | Offline OSV CVE checks across 12 lockfiles (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `uv.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`, `gradle.lockfile`, `packages.lock.json`) plus malicious install scripts and `pip` extra-index risks |

> **Known limitation (`AUTH-004`):** Next.js `middleware.{ts,js}` guards with static or simple prefix `config.matcher` patterns are traced automatically during directory scans; complex regex matchers and single-file scans still require local checks or `// wolfgate:ignore AUTH-004`.

---

## Public Benchmark Results

Evaluated against 4 pinned public vulnerable repositories (OWASP Juice Shop, OWASP PyGoat, Bridgecrew TerraGoat, StepSecurity GitHub Actions Goat) using `examples/benchmark.rs`:

| Metric | Baseline | Calibrated | Delta |
| :--- | ---: | ---: | ---: |
| **Precision** | 72.3% | **91.8%** | +19.5 pp |
| **Recall** | 98.8% | **99.4%** | +0.6 pp |
| **F1 Score** | 83.5% | **95.5%** | +12.0 pp |
| **False Positives** | 64 | **15** | -76.6% |
| **Secret Leaks in Output** | 0 | **0** | PASS |
| **Total Scan Time (4 repos)** | 2,753 ms | **2,813 ms** | — |

Full per-repository metrics and expectations are in [benchmarks/public/baseline-results.md](benchmarks/public/baseline-results.md).

---

## CLI Reference

```bash
# Formats: terminal (default), json, sarif, github, markdown
wolfgate scan . --format sarif --output wolfgate.sarif
wolfgate scan . --format github
wolfgate scan . --format markdown

# Baselines, filtering, and custom YAML rules
wolfgate baseline save . --exclude "tests/fixtures/**"
wolfgate scan . --baseline .wolfgate-baseline.json --fail-on high
wolfgate scan . --category db --skip-rule DB-001
wolfgate scan . --rules-dir ./custom-rules
wolfgate scan . --require-db   # exit 2 if a detected lockfile ecosystem lacks advisory coverage

# Git-aware and history scanning
wolfgate scan . --staged
wolfgate scan . --diff origin/main
wolfgate history . --depth 200 --all

# CI/CD-only, offline OSV cache, readiness check, read-only live probe, and optional local-LLM summary
wolfgate ci . --format sarif --output ci.sarif
wolfgate db update
wolfgate doctor .
wolfgate probe https://staging.example.com --authorized --expect-auth
wolfgate scan . --llm-summary --llm-url http://127.0.0.1:11434 --llm-model llama3.2
wolfgate rules list
```

- **Local web viewer:** Open `viewer/` to inspect JSON or SARIF reports offline in a read-only browser UI (see [viewer/README.md](viewer/README.md)).
- **Inline ignores:** Add a comment containing `wolfgate:ignore <RULE-ID>` on the finding's line or on a comment-only line immediately above it. Multiple rule IDs can be separated by spaces or commas.
- **Project config:** Run `wolfgate init` to generate `.wolfgate.toml` (`exclude`, `ignore_rules`, `rules_dir`, `osv_cache_dir`).

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Clean — no findings at or above `--fail-on` (default `high`) |
| `1` | Findings at or above `--fail-on` (or `doctor` readiness issues) |
| `2` | Runtime, config, or invalid argument error (also `scan --require-db` dependency coverage gaps) |

---

## CI, GitHub Action & Pre-Commit

### GitHub Actions (Reusable Action)

Pin to a full 40-character commit SHA and pass a pinned release `version`:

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

The action downloads the matching release archive, verifies its SHA-256 checksum against `SHA256SUMS.txt`, and runs `wolfgate scan`.

### `pre-commit` Framework

```yaml
repos:
  - repo: https://github.com/AyoubElleuch/WolfGate
    rev: v0.1.0
    hooks:
      - id: wolfgate
```

### Local Hook & CI Dry-Run Scripts

```bash
./scripts/install-hooks.sh         # Install Git pre-commit hook using `wolfgate scan --staged`
./scripts/run-ci-local.sh -n       # Dry-run GitHub Actions locally via Docker + act (dummy secrets only)
```

---

## Security & License

- **Security policy:** See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
- **License:** MIT — see [LICENSE](LICENSE).
