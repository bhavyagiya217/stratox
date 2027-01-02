# Stratox | Hybrid Cloud FinOps Static Analyzer & DevSecOps PR Bot

Stratox is a deterministic Cloud Financial Operations (FinOps) and DevSecOps platform built with Next.js 14 and FastAPI. It pairs a deterministic `python-hcl2` Terraform AST parser, region-aware SKU/storage cost engine, and repo-level Policy-as-Code rules (`.stratox.yml`) with optional Google Gemini optimization reports—and enforces Base vs. Head PR cost deltas and security gates directly on GitHub Pull Requests with zero LLM calls required.

- **Live Frontend:** https://stratox-psi.vercel.app/
- **Live Backend Healthcheck:** https://stratox.onrender.com/

---

## Architecture & Capabilities

- **Deterministic HCL AST, Regional Pricing & Security Engine (`api/engine.py`):**
  - **Expanded HCL AST Parsing (`parse_terraform_hcl`):** Parses `.tf` blocks via `python-hcl2` (handling `${var.*}` placeholders cleanly without guessing) to extract resource attributes, lowercased resource `tags`, `provider "aws"` `region` blocks, and structured `SKU` vs `Config` items across:
    - **Compute (`aws_instance`):** `t3.medium` (`$30.37/mo`), `m5.large` (`$70.08/mo`), `m5.2xlarge` (`$280.32/mo`).
    - **Relational Databases (`aws_db_instance`):** `instance_class` reference baselines (`db.t3.micro` `$12.41/mo`, `db.t3.medium` `$49.64/mo`, `db.r5.large` `$182.50/mo`, `db.r5.12xlarge` `$4,380.00/mo`), numeric `allocated_storage` (`gp2`/`gp3`), `multi_az = true` doubling of compute + storage, plus `HIGH` flags for `publicly_accessible = true` and explicit `storage_encrypted = false`.
    - **EBS Storage (`aws_ebs_volume`):** Defaults `type` to `gp2` (`$0.10/GB-mo`), prices `gp3` (`$0.08/GB-mo`) for numeric `size`, and surfaces `$0.00` with a descriptive `Config:` label when `size` is missing or a Terraform variable expression.
    - **NAT Gateways (`aws_nat_gateway`):** Reuses the `NAT_GATEWAY_HOURLY_USD` (`$0.045/hr × 730h = $32.85/mo`) base hourly constant (excluding data processing).
    - **Security Groups (`aws_security_group`):** Walks `ingress` blocks for `0.0.0.0/0` and `::/0`, flagging port ranges covering `22` (SSH), `3389` (RDP), `3306` (MySQL), or `5432` (PostgreSQL) as `HIGH · Open Security Group` and other open ingress rules as `MEDIUM` without duplicate flag spam.
    - **S3 & Secrets:** Flags `public-read` / `public-read-write` ACLs, disabled S3 Public Access Block booleans, and potential hardcoded `AKIA...` AWS Access Keys (`CRITICAL`).
  - **Region-Aware Reference Multipliers (`REGION_PRICE_MULTIPLIERS`):** Keeps `us-east-1` (`1.0`) and `us-east-2` (`1.0`) as canonical baselines and applies illustrative reference multipliers (e.g., `ap-south-1` `×1.05`, `eu-west-1` `×1.08`, `eu-west-3` `×1.12`; unlisted regions fall back to `1.0`) extracted from `provider "aws"` blocks, surfacing `region`, `region_multiplier`, and `pricing_basis` in `static_audit` and CLI output. *(These are static reference factors relative to `us-east-1`, not live AWS Price List API quotes.)*
  - **`build_static_audit`:** Emits structured `static_audit` JSON (`parsed_resources` with clean `SKU` vs `Config` labels, `security_flags`, `deterministic_baseline_cost`, `budget_status`, `region`, `region_multiplier`, and `pricing_basis`).
- **Policy-as-Code (`.stratox.yml`):**
  - `load_policy_config` and `evaluate_policies` enforce repo-configured `budget.monthly_limit_usd`, `security.block_on_severities` (default `["HIGH", "CRITICAL"]`), `rules.blocked_instance_types` (`HIGH`), `rules.allowed_regions` (`HIGH`), and `rules.required_tags` (`MEDIUM`).
- **Tiered Gemini Fallback & Graceful Degradation (`api/main.py`):**
  - Supports 5 analysis modes (`design`, `iac_scan`, `zombie_hunter`, `multi_cloud`, `security`) with strict Pydantic v2 validation (`5`–`4000` stripped chars, `Literal` mode check, non-negative `budget_limit`), cost invariants (`0 <= optimized_cost <= initial_cost`, `total_savings = initial_cost - optimized_cost`), leak/length guards, and per-IP `slowapi` rate limiting (`10/minute`).
  - Queries `gemini-3.5-flash-lite` → `gemini-3.1-flash-lite` → `gemini-4-hydrogen` → `gemini-4-argon` with a strict `20,000 ms` per-model timeout (`HttpOptions(timeout=20_000)`, `attempts=1`), retrying only transient errors (`408`/`429`/`503`/`504`, timeouts, or malformed output).
  - **Graceful Static-Only Degradation:** If `GEMINI_API_KEY` is unconfigured or all models fail, `POST /analyze-infrastructure` returns HTTP `200` with `status: "Degraded (Static Only)"`, `routing_node: "static-engine-only"`, baseline costs from Python, and the full `static_audit` payload.
- **Interactive Dashboard (`app/page.tsx`):**
  - Tabs: **Architecture**, **IaC Scan** (with local **`.tf` file upload**), **Idle Waste** (formerly `Zombies`, mode `zombie_hunter`), **Multi-Cloud Compare**, and **Security Check**.
  - Optional **Monthly Budget Cap (`$/mo`)** input next to `Execute Analysis`.
  - Split results panel: **Static Engine Audit (Deterministic Python)** (`PASS` / `BUDGET EXCEEDED` pill, `SKU` vs `Config` resource cards, severity badges) above **AI Optimization Plan** (GFM Markdown via `react-markdown` + `remark-gfm`, `Before`/`After`/`Saved` telemetry, `Copy`, `.md` export).
  - `localStorage` **Recent Scans** persistence (last 10 scans + cumulative spend/savings), responsive layout, `60s` `AbortController` timeout, and `Routing Node` latency (`latency_ms`) + `deterministic_hits` display.

![Stratox Live Production Dashboard](docs/assets/prod-dashboard.png)

---

## GitHub PR Bot, PR Cost Delta & Policy-as-Code

The deterministic CLI (`api/cli.py`) and GitHub Action (`.github/workflows/stratox-pr-audit.yml`) run on pull requests touching `**.tf`, `.stratox.yml`, or the workflow file—requiring **zero LLM API calls or secrets**:

- **Base vs. Head PR Cost Delta (`--base-path`):** Checks out the PR base commit into `.stratox-base` (excluded from head scans and `.gitignore`) and passes `--base-path .stratox-base` to emit `**PR Cost Delta:** +/-$.../mo (Base: $.../mo → Head: $.../mo)` and a `### Cost Delta Breakdown` table (`ADDED`, `MODIFIED`, `REMOVED`, plus unchanged count).
- **Policy-as-Code Gate:** Auto-discovers `.stratox.yml` (or accepts `--config <path>` and optional `--budget <usd>` override) and exits `1` when Head exceeds `monthly_limit_usd` or triggers any security/policy finding in `block_on_severities`.
- **Single In-Place PR Comment:** Upserts one comment keyed by `<!-- stratox-pr-audit -->` rather than posting duplicate comments across commits.

### Verified PR Evidence

- **PR #2 Fix-and-Pass Loop (https://github.com/bhavyagiya217/stratox/pull/2):**
  - **Initial Blocked Run ([Actions Run `53151887679`](https://github.com/bhavyagiya217/stratox/actions/runs/53151887679)):** Flagged `examples/demo_infra.tf` (`m5.2xlarge` at `$280.32/mo` vs `$200.00/mo` cap + `HIGH · S3 Public Read` on `acl = "public-read"`), posting the `❌ BLOCKED` PR comment and failing `stratox-audit` in `17s` *(no separate screenshot was archived for this intermediate blocked state; verified via Actions run `53151887679`)*.
  - **Remediation (`ed92ae3`) & In-Place Pass ([Actions Run `53152474192`](https://github.com/bhavyagiya217/stratox/actions/runs/53152474192)):** Swapped to `t3.medium` (`$30.37/mo`) and `acl = "private"`, updating the **same** PR comment ([comment `8283197627`](https://github.com/bhavyagiya217/stratox/pull/2#issuecomment-8283197627)) in-place to `✅ PASS` (`$30.37/mo` vs `$200.00/mo`) and flipping `stratox-audit` green in `17s`.
- **PR #3 Policy-as-Code Verification (https://github.com/bhavyagiya217/stratox/pull/3):** Executed `.stratox.yml` gate live in CI ([Actions Run `53164324642`](https://github.com/bhavyagiya217/stratox/actions/runs/53164324642)), passing in `14s` (`✅ PASS`, `$30.37/mo` vs `$200.00/mo`).

![PR #2 In-Place PASS Comment](docs/assets/pr2-pass.png)

---

## Tech Stack

- **Frontend:** Next.js 14, React 18, TypeScript, Tailwind CSS, `react-markdown`, `remark-gfm`, `lucide-react`
- **Backend & CLI:** FastAPI, Uvicorn, Pydantic v2, `slowapi`, `python-hcl2`, `PyYAML`, `google-genai`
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
# Add GEMINI_API_KEY in api/.env (optional; static audit still works without it)
uvicorn api.main:app --reload --port 8000

# 3. Frontend setup
npm install
# Optional: point local UI to local FastAPI backend
# set NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
npm run dev

# 4. Run unit tests, deterministic CLI scan (single tree or Base vs. Head delta), lint, and build
python -m pytest -v
python -m api.cli --path examples/demo_infra.tf --config .stratox.yml
python -m api.cli --path . --base-path .stratox-base --config .stratox.yml
npm run lint
npm run build
```
