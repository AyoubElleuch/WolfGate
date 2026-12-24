<p align="center">
  <img src="wolfgate-logo.svg" alt="WolfGate logo" width="160" />
</p>

# WolfGate

WolfGate is an offline-first security scanner CLI written in Rust, Bash, and YAML. It scans repositories, APIs, databases, containers, dependencies, secrets, and CI/CD workflows without cloud AI API keys or code uploads.

## What It Checks

- **Secrets:** Known key prefixes, high-entropy strings, and private key headers. Output always masks secret values (e.g. `AKIA****XY`).
- **Docker and `.env`:** Root `USER`, `:latest` base images, `ADD` URLs, and committed `.env` files with values.
- **API and session security:** Plain `http://` endpoints, disabled TLS checks, permissive CORS, missing rate limits or timeouts, weak JWT settings, missing cookie flags (`HttpOnly`, `Secure`, `SameSite`), and tokens in URLs or logs.
- **Database configs and SQL:** Missing TLS (`sslmode=require`), publicly bound ports, default credentials, broad grants or missing RLS, string-interpolated SQL, and missing query timeouts or pool caps.
- **Dependencies:** Offline lockfile checks (`Cargo.lock`, `package-lock.json`, `requirements.txt`) against a local OSV JSON cache.
- **GitHub Actions CI/CD:** Attack-path chains (`pull_request_target`), untrusted `${{ github.event.* }}` interpolation in `run:` blocks, unpinned actions, broad `permissions:`, `curl | bash`, and inline secret echoes.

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
wolfgate baseline save .
wolfgate rules list
```

### Exit Codes

- `0` — Clean (no findings at or above `--fail-on`, default `high`).
- `1` — Findings at or above `--fail-on`.
- `2` — Runtime, config, or argument error.

## Status

Early development. See the roadmap for Phase 1–4 progress.

## License

MIT. See [LICENSE](LICENSE).
