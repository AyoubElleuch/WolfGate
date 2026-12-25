# WolfGate Benchmark Scorecard: public-vulnerable-baseline

- Tool version: `0.1.0`
- Total scan duration: `2753 ms`
- Secret-leak check: `PASS` (0 leak(s))
- Aggregate grade: **Better**

## Pinned Repositories

| Repo | Source | Pinned Commit SHA |
| :--- | :--- | :--- |
| `owasp-juice-shop` | `juice-shop/juice-shop` | `2ce4a9b3f6eabb27affe2cdb80cee71958142ac2` |
| `owasp-pygoat` | `adeyosemanputra/pygoat` | `2aa4cc14f251e4a780e94e200aed6b36a5b15c21` |
| `bridgecrew-terragoat` | `bridgecrewio/terragoat` | `729f8da62c6a85ce4af5ad3d123de97776d954c4` |
| `stepsecurity-github-actions-goat` | `step-security/github-actions-goat` | `4da23c8602b4589bacdf7de77240113e02cdb884` |

## Baseline Results

| Repo | TP | FP | FN | Untriaged | Precision | Recall | F1 | FDR | Time (ms) | Leaks | Grade |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| owasp-juice-shop | 45 | 64 | 0 | 0 | 41.3% | 100.0% | 58.4% | 58.7% | 1567 | 0 | Worse |
| owasp-pygoat | 62 | 0 | 2 | 0 | 100.0% | 96.9% | 98.4% | 0.0% | 215 | 0 | Better |
| bridgecrew-terragoat | 14 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 942 | 0 | Better |
| stepsecurity-github-actions-goat | 46 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 29 | 0 | As Expected |
| **Total** | **167** | **64** | **2** | **0** | **72.3%** | **98.8%** | **83.5%** | **27.7%** | **2753** | **0** | **Better** |

## Key Calibration Findings

- **Top false-positive root causes (`owasp-juice-shop`):**
  - `API-001` flagged 44 localization files (`data/static/i18n/*.json`) and 14 static seed/config/snippet files containing plain `http://` links in UI text or metadata.
  - `CODE-002` flagged 5 JavaScript/TypeScript `yaml.load(...)` calls (`js-yaml` v4 defaults to safe parsing; unsafe `yaml.load` without `SafeLoader` is Python-specific).
- **Top false-negative root causes (`owasp-pygoat`):**
  - `CODE-001` missed a multi-line `subprocess.Popen(..., shell=True)` call where `shell=True` appears on the line after `subprocess.Popen(`.
  - `DB-004` missed a Python f-string SQL query (`f"SELECT ... {var}"`).

## Calibrated Results

After fixing the top FP/FN root causes (`API-001` localization JSON skip, `AUTH-004` custom auth helper recognition, `CODE-001` shell-free `execFileSync` + multi-line Python `subprocess(..., shell=True)`, `CODE-002` `.$eval`/`.$$eval` + Python-only `yaml.load`, `DB-004` quoted Python f-strings, and `SEC-002` `SCREAMING_SNAKE_CASE` enum skip):

| Repo | TP | FP | FN | Untriaged | Precision | Recall | F1 | FDR | Time (ms) | Leaks | Grade |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| owasp-juice-shop | 44 | 15 | 1 | 0 | 74.6% | 97.8% | 84.6% | 25.4% | 1503 | 0 | Better |
| owasp-pygoat | 64 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 217 | 0 | Better |
| bridgecrew-terragoat | 14 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 1064 | 0 | Better |
| stepsecurity-github-actions-goat | 46 | 0 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 29 | 0 | As Expected |
| **Total** | **168** | **15** | **1** | **0** | **91.8%** | **99.4%** | **95.5%** | **8.2%** | **2813** | **0** | **Better** |

- **Public delta:** Precision **72.3% -> 91.8% (+19.5pp)**, FPs **64 -> 15 (-76.6%)**, Recall **98.8% -> 99.4% (+0.6pp)**, F1 **83.5% -> 95.5% (+12.0pp)**, 0 secret leaks.
- **Juice Shop FN note:** The 1 remaining `owasp-juice-shop` FN (`CODE-002` in `routes/fileUpload.ts`) previously matched only on `yaml.load` inside a `vm.runInContext(...)` string argument; scoping `yaml.load` to Python eliminates 5 JS `js-yaml` FPs as an intended trade-off.
