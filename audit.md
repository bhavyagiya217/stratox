# Stratox — Engineering Architecture, Security & Verification Matrix

## 1. System Architecture
Stratox pairs a deterministic Python Terraform static analyzer and Policy-as-Code engine (`api/engine.py`, `api/cli.py`, `.stratox.yml`) with optional Google Gemini structured advisory (`api/main.py`) and a Next.js 14 dashboard (`app/page.tsx`).

Deterministic resource parsing (`python-hcl2`), `us-east-1` 730-hour On-Demand SKU pricing anchors, security regex/AST checks, and budget policy evaluations execute synchronously in Python with zero LLM calls, ensuring consistent `static_audit` verdicts both in the web UI and in GitHub Pull Request CI gates.

---

## 2. Deterministic Engine & Policy-as-Code Controls

| Capability | Source | Deterministic Checks & Outputs |
|:---|:---|:---|
| HCL AST & Pricing | `api/engine.py` | `parse_terraform_hcl` extracts resource types, SKUs (`t3.medium` `$30.37/mo`, `m5.large` `$70.08/mo`, `m5.2xlarge` `$280.32/mo`, `db.r5.large` `$182.50/mo`, `gp2`/`gp3`, EIPs, NAT GW, EKS/GKE/AKS), `SKU` vs `Config` labels, lowercased resource `tags`, and `provider "aws"` `region` values. |
| Static Security Rules | `api/engine.py` | Detects `0.0.0.0/0`, exposed SSH/RDP (`22`/`3389`), potential AWS Access Keys (`AKIA...`), `public-read` S3 / disabled Public Access Block, and `publicly_accessible = true` / `storage_encrypted = false` RDS flags. |
| Repo Policy-as-Code | `.stratox.yml` | Configures `budget.monthly_limit_usd` (`200.0`), `security.block_on_severities` (`HIGH`, `CRITICAL`), `rules.blocked_instance_types` (`HIGH`), `rules.allowed_regions` (`HIGH`), and `rules.required_tags` (`MEDIUM`). |
| PR Audit Bot | `api/cli.py` + `.github/workflows/stratox-pr-audit.yml` | Scans `.tf` files on `pull_request` (`**.tf`, `.stratox.yml`, workflow changes), upserts a single `<!-- stratox-pr-audit -->` comment via `actions/github-script@v9`, and exits `1` on budget overrun or blocking severities. |

---

## 3. Security & Reliability Posture

- **Graceful Static-Only Degradation (`api/main.py`):** If `GEMINI_API_KEY` is missing/placeholder or all models in `model_chain` fail, `POST /analyze-infrastructure` still returns HTTP `200` with `status: "Degraded (Static Only)"`, `routing_node: "static-engine-only"`, baseline costs from Python, and the full `static_audit` object.
- **Secrets & Repo Hygiene:** `api/main.py` loads `Path(__file__).resolve().parent / ".env"` cleanly from both repo root and `api/`; `api/.env` is excluded by `.gitignore` and never committed.
- **CORS Scoping:** `CORSMiddleware` allows `https://stratox-psi.vercel.app`, `http://localhost:3000`, and `http://127.0.0.1:3000`.
- **Input Validation & Math Invariants:** `CloudRequest` strips `prompt`, enforces `5 <= len(prompt) <= 4000`, constrains `analysis_mode` via `Literal`, and validates `budget_limit >= 0.0`. `parse_gemini_result` clamps `0 <= optimized_cost <= initial_cost`, computes `total_savings = round(max(0.0, initial_cost - optimized_cost), 2)`, and rejects `< 80` char or leaked formatting output.
- **Tiered LLM Failover & Rate Limiting:** Calls `gemini-3.5-flash-lite` → `gemini-3.1-flash-lite` → `gemini-4-hydrogen` → `gemini-4-argon` with strict `20,000 ms` per-model HTTP timeouts (`attempts=1`), failing fast on `400` errors and retrying only transient `408`/`429`/`503`/`504`, timeouts, or malformed output. `slowapi` enforces `10/minute` per client IP (`HTTP 429` JSON).
- **Frontend Safeguards (`app/page.tsx`):** Rejects empty/whitespace submissions, enforces `60s` `AbortController` timeouts, renders explicit `role="alert"` HTTP errors, formats GFM tables with `react-markdown` + `remark-gfm`, and persists up to 10 recent scans in `localStorage`.

---

## 4. Verification Record

- **Backend & Policy Unit Tests (`python -m pytest -v`):** **16 passed** (`tests/test_api.py`), covering healthcheck (`{"status": "ok"}`), `422` input validation, cost clamping, regex/AST security rules, SKU pricing anchors, `parse_terraform_hcl`, `latency_ms` / `deterministic_hits`, `budget_limit` `PASS`/`EXCEEDED`/`422`, graceful static-only degradation, CLI blocked/passing runs, blocked instance types, disallowed AWS regions, `MEDIUM` vs blocking required-tag rules, `--budget` override precedence, and malformed YAML rejection.
- **Frontend Checks:** `npm run lint` (`✔ No ESLint warnings or errors`) and `npm run build` (`next build` static export clean).
- **PR #2 GitHub Actions Evidence (`https://github.com/bhavyagiya217/stratox/pull/2`):**
  - Run `53151887679` (`50fab7e`): Blocked (`failure` in `17s`) with `$280.32/mo` vs `$200.00/mo` and `HIGH · S3 Public Read`.
  - Run `53152474192` (`ed92ae3`): Passed (`success` in `17s`) after remediating to `t3.medium` and `acl = "private"`, editing comment `8283197627` in-place to `✅ PASS` (`$30.37/mo`).
- **Live Production Verification (`https://stratox-psi.vercel.app/` & `https://stratox.onrender.com/`):** Verified `Static Engine Audit (Deterministic Python)` rendering `BUDGET EXCEEDED`, `aws_instance.web` (`SKU: m5.2xlarge`, `$280.32/mo`), `aws_s3_bucket.data` (`Config: public-read`, `$0.00/mo`), `HIGH · S3 Public Read`, `gemini-3.5-flash-lite` (`4.0s · 4 hits`), and `0` console/CORS/hydration errors.

---

## 5. Known Limitations

- **Static Reference Pricing Table:** Uses a curated `us-east-1` 730-hour On-Demand SKU table rather than live AWS Price List, GCP Cloud Billing, or Azure Retail Prices API synchronization.
- **Client-Side Persistence Only:** Scan history and cumulative totals live in browser `localStorage` (up to 10 scans) with no multi-tenant user authentication or server-side Postgres storage yet.
- **Render Free-Tier Cold Starts:** Initial requests after Render idles incur a ~50s container spin-up before dropping to ~1–4s warm latency.
- **Repository-Wide CLI Totals:** `api/cli.py` sums baseline monthly costs across all `.tf` files under `--path` rather than computing a base-vs-head PR cost delta.
