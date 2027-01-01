# Stratox | Hybrid Cloud FinOps Static Analyzer & DevSecOps PR Bot

Stratox is a deterministic Cloud Financial Operations (FinOps) and DevSecOps platform built with Next.js 14 and FastAPI. It pairs a deterministic `python-hcl2` Terraform AST parser, an AWS Price List JSON snapshot + baseline fallback pricing engine, and repo-level Policy-as-Code rules (`.stratox.yml`) with SQLite/Postgres workspace persistence and optional Google Gemini optimization reports—and enforces Base vs. Head PR cost deltas and security gates directly on GitHub Pull Requests with zero LLM calls required.

- **Live Frontend:** https://stratox-psi.vercel.app/
- **Live Backend Healthcheck:** https://stratox.onrender.com/

---

## Architecture & Capabilities

- **Deterministic HCL AST, Snapshot Pricing & Security Engine (`api/engine.py`):**
  - **Expanded HCL AST Parsing (`parse_terraform_hcl`):** Parses `.tf` blocks via `python-hcl2` (handling UTF-8 BOMs and `${var.*}` placeholders without guessing) to extract resource attributes, lowercased resource `tags`, `provider "aws"` `region` blocks, and structured `SKU` vs `Config` items across:
    - **Compute (`aws_instance`):** `t3.medium`, `m5.large`, `m5.2xlarge`, `m5.24xlarge`.
    - **Relational Databases (`aws_db_instance`):** `instance_class` (`db.t3.micro`, `db.t3.medium`, `db.r5.large`, `db.r5.12xlarge`), numeric `allocated_storage` (`gp2`/`gp3`), `multi_az = true` doubling of compute + storage, plus `HIGH` flags for `publicly_accessible = true` and explicit `storage_encrypted = false`.
    - **EBS Storage (`aws_ebs_volume`):** Defaults `type` to `gp2`, prices `gp2`/`gp3` for numeric `size`, and surfaces `$0.00` with a descriptive `Config:` label when `size` is missing or a variable expression.
    - **NAT Gateways (`aws_nat_gateway`):** Uses regional snapshot `nat_gateway_hourly × 730h` when present or falls back to `NAT_GATEWAY_HOURLY_USD` (`$0.045/hr × 730h = $32.85/mo`, excluding data processing).
    - **Security Groups (`aws_security_group`):** Walks `ingress` blocks for `0.0.0.0/0` and `::/0`, flagging port ranges covering `22` (SSH), `3389` (RDP), `3306` (MySQL), or `5432` (PostgreSQL) as `HIGH · Open Security Group` and other open ingress rules as `MEDIUM` without duplicate flag spam.
    - **S3 & Secrets:** Flags `public-read` / `public-read-write` ACLs, disabled S3 Public Access Block booleans, and potential hardcoded `AKIA...` AWS Access Keys (`CRITICAL`).
  - **AWS Price List Bulk Snapshot + Baseline Fallback (`scripts/sync_aws_pricing.py`, `data/aws_pricing_snapshot.json`):**
    - `scripts/sync_aws_pricing.py` incrementally streams AWS's public unauthenticated Price List bulk offers with `ijson` (constant memory over ~462 MB EC2 and ~31 MB RDS regional files) across `us-east-1`, `us-east-2`, `us-west-2`, `ap-south-1`, `eu-west-1`, and `eu-west-3`.
    - `api/engine.py` caches `data/aws_pricing_snapshot.json` lazily (`STRATOX_PRICING_SNAPSHOT_PATH` override supported), falls back cleanly to curated `us-east-1` baseline rates + `REGION_PRICE_MULTIPLIERS` for unlisted SKUs or regions, and emits `pricing_source` (`aws-price-list-snapshot`, `mixed-snapshot-and-baseline`, or `illustrative-baseline`), `pricing_as_of`, and `pricing_basis` in `static_audit` and CLI output.
    - Weekly GitHub Action (`.github/workflows/sync-aws-pricing.yml`, `cron: '0 6 * * 1'` + `workflow_dispatch`) re-runs the sync and opens or updates a `bot/aws-pricing-sync` pull request for review before touching `main`.
- **Policy-as-Code (`.stratox.yml`):**
  - `load_policy_config` and `evaluate_policies` enforce repo-configured `budget.monthly_limit_usd`, `security.block_on_severities` (default `["HIGH", "CRITICAL"]`), `rules.blocked_instance_types` (`HIGH`), `rules.allowed_regions` (`HIGH`), and `rules.required_tags` (`MEDIUM`).
- **Dual-Mode Workspace Persistence (`api/db.py`, `api/main.py`):**
  - Automatically uses Postgres (`psycopg[binary]`, compatible with Supabase, Neon, or Render Postgres; normalizes `postgres://` and applies `sslmode=require` on non-local hosts) when `DATABASE_URL` is set, or falls back to local SQLite (`STRATOX_SQLITE_PATH`, default `api/data/stratox.db`) with zero configuration.
  - Endpoints: `GET /db-status`, `GET /scans`, `DELETE /scans`, `GET /policy`, and `PUT /policy`. Completed scans (including `Degraded (Static Only)` fallback runs) persist asynchronously/safely with `AKIA...` access keys redacted before storing `prompt_preview`; database outages log warnings and never fail `/analyze-infrastructure`.
  - *(Note: Currently scoped to a single `'default'` workspace with no authentication; configure `DATABASE_URL` in production since Render free-tier disks are ephemeral across restarts.)*
- **Tiered Gemini Fallback & Graceful Degradation (`api/main.py`):**
  - Supports 5 analysis modes (`design`, `iac_scan`, `zombie_hunter`, `multi_cloud`, `security`) with strict Pydantic v2 validation, cost invariants (`0 <= optimized_cost <= initial_cost`, `total_savings = initial_cost - optimized_cost`), leak/length guards, `slowapi` rate limiting (`10/minute`), `20,000 ms` per-model HTTP timeouts across `gemini-3.5-flash-lite` → `gemini-3.1-flash-lite` → `gemini-4-hydrogen` → `gemini-4-argon`, and HTTP `200` `Degraded (Static Only)` fallback when AI is unavailable.
- **Interactive Dashboard (`app/page.tsx`):**
  - Hydrates **Recent Scans**, **Monitored Spend**, **Total Savings**, and default **Budget cap (`$/mo`)** from `/scans` and `/policy` with instant `localStorage` fallback, shows a storage badge (`Cloud DB`, `SQLite`, or `Local Cache`), and includes **Save Default Cap** (`PUT /policy`), local **`.tf` file upload**, split **Static Engine Audit** + **AI Optimization Plan** panels, `Copy`, `.md` export, and `60s` `AbortController` timeouts.

![Stratox Live Production Dashboard](docs/assets/prod-dashboard.png)

---

## GitHub PR Bot, PR Cost Delta & Policy-as-Code

The deterministic CLI (`api/cli.py`) and GitHub Action (`.github/workflows/stratox-pr-audit.yml`) run on pull requests touching `**.tf`, `.stratox.yml`, `data/aws_pricing_snapshot.json` (including weekly `bot/aws-pricing-sync` pricing PRs), or the workflow file—requiring **zero LLM API calls or secrets**:

- **Base vs. Head PR Cost Delta (`--base-path`):** Checks out the PR base commit into `.stratox-base` (excluded from head scans and `.gitignore`) and passes `--base-path .stratox-base` to emit `**PR Cost Delta:** +/-$.../mo (Base: $.../mo → Head: $.../mo)` and a `### Cost Delta Breakdown` table (`ADDED`, `MODIFIED`, `REMOVED`, plus unchanged count).
- **Policy-as-Code Gate:** Auto-discovers `.stratox.yml` (or accepts `--config <path>` and optional `--budget <usd>` override) and exits `1` when Head exceeds `monthly_limit_usd` or triggers any security/policy finding in `block_on_severities`.
- **Single In-Place PR Comment:** Upserts one comment keyed by `<!-- stratox-pr-audit -->` rather than posting duplicate comments across commits.

### Verified PR Evidence

- **PR #2 Fix-and-Pass Loop (https://github.com/bhavyagiya217/stratox/pull/2):**
  - **Initial Blocked Run ([Actions Run `53151887679`](https://github.com/bhavyagiya217/stratox/actions/runs/53151887679)):** Flagged `examples/demo_infra.tf` (`m5.2xlarge` at `$280.32/mo` vs `$200.00/mo` cap + `HIGH · S3 Public Read` on `acl = "public-read"`), posting the `❌ BLOCKED` PR comment and failing `stratox-audit` in `17s` *(verified via run `53151887679`; no separate blocked-PR screenshot was archived)*.
  - **Remediation (`ed92ae3`) & In-Place Pass ([Actions Run `53152474192`](https://github.com/bhavyagiya217/stratox/actions/runs/53152474192)):** Swapped to `t3.medium` (`$30.37/mo`) and `acl = "private"`, updating the **same** PR comment ([comment `8283197627`](https://github.com/bhavyagiya217/stratox/pull/2#issuecomment-8283197627)) in-place to `✅ PASS` (`$30.37/mo` vs `$200.00/mo`) and flipping `stratox-audit` green in `17s`.
- **PR #3 Policy-as-Code Verification (https://github.com/bhavyagiya217/stratox/pull/3):** Executed `.stratox.yml` gate live in CI ([Actions Run `53164324642`](https://github.com/bhavyagiya217/stratox/actions/runs/53164324642)), passing in `14s`.
- **PR #4 PR Cost Delta Verification (https://github.com/bhavyagiya217/stratox/pull/4):** Verified `.stratox-base` dual-checkout and `--base-path` delta report live in CI ([Actions Run `53319454674`](https://github.com/bhavyagiya217/stratox/actions/runs/53319454674), merged at `03b6d4e`), confirming zero double-counting and `$0.00/mo` delta on unchanged resources in `20s`.
- **Draft PR #6 Non-Compliant Cost Delta & Policy-Block Showcase (`DO NOT MERGE` — https://github.com/bhavyagiya217/stratox/pull/6):** Kept intentionally unmerged as live CI evidence of non-zero PR Cost Delta (`Base: $30.37/mo` → `Head: $791.52/mo`, `+$761.15/mo`) priced from `aws-price-list-snapshot` (`2027-01-01T17:06:13Z`) in `eu-west-3`. Detected `5` `HIGH` violations (`3` Security: `RDS Publicly Accessible`, `Unencrypted Storage`, `Open Security Group` + `2` Policy: `Blocked Instance Type`, `Disallowed Region`) plus `3` `MEDIUM` `Missing Required Tags` warnings, blocking the PR check in `18s` ([Actions Run `53324456845`](https://github.com/bhavyagiya217/stratox/actions/runs/53324456845), [Comment `#8311299452`](https://github.com/bhavyagiya217/stratox/pull/6#issuecomment-8311299452)).

![PR #2 In-Place PASS Comment](docs/assets/pr2-pass.png)

![PR #6 Blocked Cost Delta & Policy Audit](docs/assets/pr6-blocked-delta.png)

---

## Tech Stack

- **Frontend:** Next.js 14, React 18, TypeScript, Tailwind CSS, `react-markdown`, `remark-gfm`, `lucide-react`
- **Backend & CLI:** FastAPI, Uvicorn, Pydantic v2, `slowapi`, `python-hcl2`, `PyYAML`, `ijson`, `psycopg[binary]`, `sqlite3`, `google-genai`
- **Verification & CI:** `pytest`, `eslint-config-next` (`next lint`), `tsc --noEmit`, GitHub Actions

---

## Local Setup & Verification Commands

```bash
# 1. Clone repository
git clone https://github.com/bhavyagiya217/stratox.git
cd stratox

# 2. Backend & CLI dependencies
pip install -r api/requirements.txt
cp api/.env.example api/.env
# Optional: set GEMINI_API_KEY and DATABASE_URL in api/.env (SQLite works automatically if DATABASE_URL is unset)
uvicorn api.main:app --reload --port 8000

# 3. Frontend setup
npm install
# Optional: point local UI to local FastAPI backend
# set NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
npm run dev

# 4. Sync AWS Price List bulk snapshot, run tests, CLI audit, lint, and build
python scripts/sync_aws_pricing.py --output data/aws_pricing_snapshot.json
python -m pytest -v
python -m api.cli --path examples/demo_infra.tf --config .stratox.yml
python -m api.cli --path . --base-path .stratox-base --config .stratox.yml
npm run lint
npm run build
```
