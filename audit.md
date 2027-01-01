# Stratox — Engineering Architecture, Security & Verification Matrix

## 1. System Architecture
Stratox pairs a deterministic Python Terraform static analyzer, AWS Price List bulk snapshot + illustrative fallback pricing engine, and Policy-as-Code evaluator (`api/engine.py`, `api/cli.py`, `scripts/sync_aws_pricing.py`, `.stratox.yml`) with dual-mode Postgres/SQLite persistence (`api/db.py`), optional Google Gemini structured advisory (`api/main.py`), and a Next.js 14 dashboard (`app/page.tsx`).

Deterministic resource parsing (`python-hcl2`), snapshot/baseline pricing lookups, AST security checks, budget/policy gates, and Base vs. Head PR cost deltas execute synchronously in Python with zero LLM calls, ensuring consistent `static_audit` verdicts both in the web UI and in GitHub Pull Request CI gates.

---

## 2. Deterministic Engine, Snapshot Sync & Persistence Controls

| Capability | Source | Deterministic Checks & Outputs |
|:---|:---|:---|
| AWS Snapshot Sync | `scripts/sync_aws_pricing.py` + `data/aws_pricing_snapshot.json` | Incrementally streams AWS bulk EC2 (~462 MB) & RDS (~31 MB) offer JSON via `ijson` (O(1) RAM) across 6 regions (`us-east-1`, `us-east-2`, `us-west-2`, `ap-south-1`, `eu-west-1`, `eu-west-3`) for EC2 (`t3.medium`, `m5.large`, `m5.2xlarge`, `m5.24xlarge`), RDS Single-AZ MySQL (`db.t3.micro`, `db.t3.medium`, `db.r5.large`, `db.r5.12xlarge`), EBS `gp2`/`gp3` (`ebs_per_gb`), and `nat_gateway_hourly`. Preserves prior snapshot values on fetch/parse failures. |
| Weekly Pricing Sync CI | `.github/workflows/sync-aws-pricing.yml` | Runs weekly (`cron: '0 6 * * 1'`) and on `workflow_dispatch`, checks `git diff --quiet data/aws_pricing_snapshot.json`, and opens/updates a PR from `bot/aws-pricing-sync` instead of pushing directly to `main`. |
| HCL AST & Pricing Provenance | `api/engine.py` | `parse_terraform_hcl` & `build_static_audit` lazily load `data/aws_pricing_snapshot.json`, fall back to `us-east-1` baseline + `REGION_PRICE_MULTIPLIERS` for unlisted SKUs/regions, and emit `pricing_source` (`aws-price-list-snapshot`, `mixed-snapshot-and-baseline`, `illustrative-baseline`), `pricing_as_of`, and `pricing_basis`. Handles UTF-8 BOMs and `${var.*}` placeholders. |
| Static Security Rules | `api/engine.py` | AST & regex detection for `aws_security_group` `ingress` rules (`0.0.0.0/0` / `::/0` -> `HIGH` on ports covering `22`, `3389`, `3306`, `5432`, `MEDIUM` otherwise without duplicate spam), AWS Access Keys (`AKIA...`), `public-read` S3 / disabled Public Access Block, and `publicly_accessible = true` / explicit `storage_encrypted = false` RDS flags. |
| Repo Policy-as-Code & PR Delta | `.stratox.yml`, `api/cli.py`, `.github/workflows/stratox-pr-audit.yml` | Enforces `monthly_limit_usd`, `block_on_severities`, `blocked_instance_types`, `allowed_regions`, and `required_tags`. Triggers on `**.tf`, `.stratox.yml`, `data/aws_pricing_snapshot.json`, and workflow updates; checks out base SHA into `.stratox-base` (`persist-credentials: false`), emits `--base-path` **PR Cost Delta** (`ADDED`/`MODIFIED`/`REMOVED`), and upserts `<!-- stratox-pr-audit -->`. |
| Dual-Mode Persistence | `api/db.py`, `api/main.py`, `app/page.tsx` | Uses Postgres (`DATABASE_URL`, `psycopg[binary]`) or local SQLite (`STRATOX_SQLITE_PATH`, default `api/data/stratox.db`). Exposes `GET /db-status`, `GET`/`DELETE /scans`, `GET`/`PUT /policy`, and persists `scan_runs` + `workspace_policies` cleanly with `localStorage` fallback. |

---

## 3. Security & Reliability Posture

- **Credential Redaction & DB Hygiene (`api/db.py`, `.gitignore`):** `save_scan` scrubs `AKIA[0-9A-Z]{16}` keys with `[REDACTED_AWS_KEY]` before storing truncated 500-char `prompt_preview` and `analysis_output`. `GET /db-status` reports only `{"backend", "connected"}` and never exposes `DATABASE_URL` or DSN credentials. Local SQLite DB files under `api/data/` are ignored by `.gitignore`.
- **Non-Fatal Persistence Degradation (`api/db.py`, `api/main.py`):** If `init_db()`, `save_scan()`, or a configured Postgres endpoint fails, warnings are logged and `POST /analyze-infrastructure` still returns HTTP `200` with `"persisted": false` and full analysis output.
- **Graceful Static-Only AI Degradation (`api/main.py`):** If `GEMINI_API_KEY` is unconfigured or all models fail, `POST /analyze-infrastructure` still returns HTTP `200` with `status: "Degraded (Static Only)"`, `routing_node: "static-engine-only"`, and full `static_audit`.
- **Secrets, CORS & Validation:** Loads `api/.env` safely (`Path(__file__).resolve().parent / ".env"`); scopes CORS (`https://stratox-psi.vercel.app`, `http://localhost:3000`, `http://127.0.0.1:3000`); validates `prompt` length (`5`–`4000` chars), `analysis_mode`, `budget_limit >= 0`, and `PUT /policy` `monthly_budget_usd >= 0`; clamps AI cost math (`0 <= optimized_cost <= initial_cost`); limits requests via `slowapi` (`10/minute`).
- **Frontend Safeguards (`app/page.tsx`):** Enforces `60s` `AbortController` submit timeouts and `8s` mount hydration timeouts, falls back smoothly to `localStorage` (`stratox_scan_history_v1`), renders GFM Markdown with `react-markdown` + `remark-gfm`, and shows live storage mode (`Cloud DB`, `SQLite`, `Local Cache`).

---

## 4. Verification Record

- **Backend, Snapshot, AST, CLI Delta & DB Unit Tests (`python -m pytest -v`):** **26 passed** (`tests/test_api.py`), using isolated temporary `STRATOX_SQLITE_PATH` DBs per test and covering all existing suites plus offline AWS Price List fixture streaming, corrupt/missing region preservation, `pricing_source` / `pricing_as_of` / mixed fallback provenance, `AKIA...` redaction in persisted scans, `GET`/`DELETE /scans`, `GET`/`PUT /policy` (`422` validation), and graceful `/analyze-infrastructure` behavior under unreachable `DATABASE_URL`.
- **Live AWS Snapshot Sync Verification (`scripts/sync_aws_pricing.py`):** Synced `data/aws_pricing_snapshot.json` (`generated_at: 2027-01-01T17:06:13Z`) with **4/4 live EC2**, **4/4 live RDS MySQL**, **2/2 live EBS**, and **live NAT Gateway hourly** rates across all 6 configured regions (`ap-south-1`, `eu-west-1`, `eu-west-3`, `us-east-1`, `us-east-2`, `us-west-2`).
- **Frontend Checks:** `npm run lint` (`✔ No ESLint warnings or errors`) and `npm run build` (`next build` production build clean).
- **CI & Production Evidence:**
  - PR `#2`: Run `53151887679` (blocked) → `53152474192` (passed in-place).
  - PR `#3`: Run `53164324642` (`.stratox.yml` Policy-as-Code passed in `14s`).
  - PR `#4` (`03b6d4e`): Run `53319454674` (`.stratox-base` checkout & `--base-path` delta passed in `20s`), verified live on Vercel (`https://stratox-psi.vercel.app/`).
  - PR `#5` (`0e243ee`) & Live M5 Production Verification: Merged M5 directly into `main` (with `main` configured as GitHub default branch, Vercel Production Branch, and Render deploy branch, and legacy `feature/docs` retired). Verified live on Render (`Root Directory = api`): `GET /` (`200`), `GET /db-status` (`200`, `{"backend": "sqlite", "connected": true}` fallback when `DATABASE_URL` is unset), `GET /policy` (`200`), `POST /analyze-infrastructure` (`200`, `persisted: true`, `pricing_source: "aws-price-list-snapshot"`, `pricing_as_of: "2027-01-01T17:06:13Z"`), and `GET`/`DELETE /scans` (`200`).
  - Draft PR `#6` (`11c35ee`, `DO NOT MERGE`): Live blocked showcase (`stratox-audit` failed in `18s` on Actions Run `53324456845`, Comment `#8311299452`), showing `+$761.15/mo` PR Cost Delta (`$30.37/mo` → `$791.52/mo`) using `aws-price-list-snapshot` in `eu-west-3`, `5` `HIGH` violations (`3` Security, `2` Policy), and `3` `MEDIUM` tag warnings.

---

## 5. Known Limitations & Operational Caveats

- **Ephemeral Render Disk vs. Postgres Persistence:** Render free-tier containers use ephemeral local filesystems across restarts and deploys. SQLite (`api/data/stratox.db`) works automatically locally (verified on Render `/db-status` returning `sqlite`), while durable production persistence requires setting `DATABASE_URL` (e.g., Supabase, Neon, or Render Postgres).
- **Multi-Region Sibling Inheritance in CLI Directory Scans:** When scanning a directory where one `.tf` file declares `provider "aws" { region = "..." }` and another `.tf` file omits a `provider` block, `api/cli.py` propagates the first discovered `provider "aws"` region as the fallback across sibling `.tf` files in that root (for central `providers.tf` repos). As observed on Draft PR `#6`, `examples/demo_infra.tf` (no `provider` block) inherited `eu-west-3` (`$327.04/mo`) from sibling `examples/showcase_noncompliant.tf` rather than keeping `us-east-1` (`$280.32/mo`). Multi-region repositories should separate region roots or specify explicit `provider "aws"` blocks per module.
- **Single Default Workspace (No Multi-User Auth Yet):** Scan runs and workspace budget caps currently scope to `workspace_id = "default"` without per-user authentication, OAuth, or RBAC yet.
- **Snapshot Pricing Scope:** `data/aws_pricing_snapshot.json` captures published On-Demand `730h/mo` rates for curated compute/storage/NAT resources across 6 AWS regions (with RDS Single-AZ MySQL baseline doubled for `multi_az = true`). Unlisted AWS regions, GCP/Azure resources, data-transfer/egress fees, and enterprise discounts fall back to illustrative static baselines.
- **Static HCL AST Scope:** Evaluates static `.tf` HCL blocks (`python-hcl2`) without running `terraform plan` or resolving remote modules/`.tfstate`/`tfvars`; dynamic `${var.*}` sizes safely fall back to `$0.00/mo` with a `Config:` label.
- **Render Free-Tier Cold Starts:** Initial requests after Render idles incur a ~50s container spin-up before dropping to ~1–4s warm latency.
