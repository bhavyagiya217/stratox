# Stratox | Hybrid Cloud FinOps Static Analyzer & DevSecOps PR Bot

Stratox is a deterministic Cloud Financial Operations (FinOps) and DevSecOps platform built with Next.js 14 and FastAPI. It pairs a deterministic `python-hcl2` Terraform AST parser, `us-east-1` SKU cost anchor engine, and repo-level Policy-as-Code rules (`.stratox.yml`) with optional Google Gemini optimization reports—and enforces cost and security gates directly on GitHub Pull Requests with zero LLM calls required.

- **Live Frontend:** https://stratox-psi.vercel.app/
- **Live Backend Healthcheck:** https://stratox.onrender.com/

---

## Architecture & Capabilities

- **Deterministic HCL AST & Security Engine (`api/engine.py`):**
  - `parse_terraform_hcl`: Parses `.tf` blocks via `python-hcl2` to extract resource types, instance SKUs (`instance_type`, `instance_class`, etc.), resource-level `tags` keys (lowercased), `provider "aws"` `region` settings, and risky attributes (`acl = "public-read"`, `publicly_accessible = true`, `storage_encrypted = false`, `0.0.0.0/0`, ports `22`/`3389`, and hardcoded `AKIA...` keys).
  - `anchor_cloud_pricing`: Grounds monthly USD estimates against an `us-east-1` 730-hour On-Demand baseline (`t3.medium` `$30.37/mo`, `m5.large` `$70.08/mo`, `m5.2xlarge` `$280.32/mo`, `db.r5.large` `$182.50/mo`, `gp2` `$0.10/GB-mo` vs `gp3` `$0.08/GB-mo`, idle Elastic IPs `$3.65/mo`, NAT Gateways `$32.85/mo`, and EKS/GKE/AKS control planes).
  - `build_static_audit`: Emits structured `static_audit` JSON (`parsed_resources` with `SKU` vs `Config` labels, `security_flags`, `deterministic_baseline_cost`, and `budget_status` `PASS` / `EXCEEDED` / `UNSET`).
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

---

## GitHub PR Bot & Policy-as-Code

The deterministic CLI (`api/cli.py`) and GitHub Action (`.github/workflows/stratox-pr-audit.yml`) run on pull requests touching `**.tf`, `.stratox.yml`, or the workflow file—requiring **zero LLM API calls or secrets**:

- Auto-discovers `.stratox.yml` (or accepts `--config <path>` and optional `--budget <usd>` override).
- Upserts a single PR comment marked with `<!-- stratox-pr-audit -->` (no duplicate comment spam).
- Exits `1` to block the PR check when `monthly_limit_usd` is exceeded or any security/policy finding matches `block_on_severities`.

### Verified PR #2 Evidence (Fix-and-Pass Loop)

- **PR:** https://github.com/bhavyagiya217/stratox/pull/2
- **Initial Blocked Run ([Actions Run `53151887679`](https://github.com/bhavyagiya217/stratox/actions/runs/53151887679)):** Flagged `examples/demo_infra.tf` (`m5.2xlarge` at `$280.32/mo` vs `$200.00/mo` cap + `HIGH · S3 Public Read` on `acl = "public-read"`), posting the `❌ BLOCKED` PR comment and failing `stratox-audit` in `17s`.
- **Remediation (`ed92ae3`) & In-Place Pass ([Actions Run `53152474192`](https://github.com/bhavyagiya217/stratox/actions/runs/53152474192)):** Swapped to `t3.medium` (`$30.37/mo`) and `acl = "private"`, updating the **same** PR comment ([comment `8283197627`](https://github.com/bhavyagiya217/stratox/pull/2#issuecomment-8283197627)) in-place to `✅ PASS` (`$30.37/mo` vs `$200.00/mo`) and flipping `stratox-audit` green in `17s`.

<!-- Optional screenshots: upload PNGs into docs/assets/ and uncomment below
![Stratox PR Audit Pass Comment](docs/assets/pr-audit-pass.png)
![Stratox Static Engine Audit UI](docs/assets/static-engine-audit-ui.png)
-->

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

# 4. Run unit tests, deterministic CLI scan, lint, and production build
python -m pytest -v
python -m api.cli --path examples/demo_infra.tf --config .stratox.yml
npm run lint
npm run build
```
