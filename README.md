# Stratox | Cloud FinOps & DevSecOps Assistant

Stratox is a hybrid Cloud Financial Operations (FinOps) and DevSecOps assistant built with Next.js 14 and FastAPI. It pairs a deterministic regex rule and SKU pricing pre-scanner with structured Google Gemini analysis to evaluate architecture prompts, Infrastructure-as-Code snippets, cloud resource inventories, multi-cloud tradeoffs, and security misconfigurations.

## Architecture & Capabilities

- **Deterministic Pre-Scanner & Pricing Anchor (`api/engine.py`):**
  - `scan_security_rules`: Regex checks for open CIDR (`0.0.0.0/0`), exposed SSH/RDP (`22`/`3389`), potential AWS Access Keys (`AKIA...`), public S3 settings (`public-read`, `public_access_block = false`), and public/unencrypted RDS flags (`public_accessible = true`, `storage_encrypted = false`).
  - `anchor_cloud_pricing`: Matches common SKUs/resources (`t3.medium`, `m5.large`, `m5.2xlarge`, `db.r5.large`, `gp2` EBS, idle Elastic IPs, NAT Gateways, and EKS/GKE/AKS control planes) against reference `us-east-1` monthly USD rates before LLM inference.
- **5 Analysis Modes (`api/main.py`):**
  - `design` (Architecture), `iac_scan` (Shift-Left IaC Scan), `zombie_hunter` (Idle Resource Review), `multi_cloud` (AWS vs GCP vs Azure Comparison), and `security` (DevSecOps Check).
  - Enforces strict Pydantic input validation (`5`–`4000` stripped chars, `Literal` mode check), cost math invariants (`optimized_cost <= initial_cost`, `total_savings = initial_cost - optimized_cost`), and output leak/length guards.
- **Tiered Gemini Fallback Chain & Guardrails:**
  - Queries `gemini-3.5-flash-lite` first, falling back sequentially to `gemini-3.1-flash-lite`, `gemini-4-hydrogen`, and `gemini-4-argon` only on transient errors (`408`/`429`/`503`/`504`, timeouts, or empty/malformed responses) with a strict 20-second per-model timeout (`HttpOptions(timeout=20_000)`).
  - Protected with per-IP `slowapi` rate limiting (`10/minute` returning HTTP `429`).
- **Next.js 14 Frontend (`app/page.tsx`):**
  - Renders Markdown reports and GFM tables cleanly via `react-markdown` + `remark-gfm`, surfaces explicit HTTP/timeout error states (`60s` `AbortController`), displays the active `model_used`, and supports Markdown copy and `.md` export.

## Tech Stack

- **Frontend:** Next.js 14, React 18, TypeScript, Tailwind CSS, `react-markdown`, `remark-gfm`, `lucide-react`
- **Backend:** FastAPI, Uvicorn, Pydantic v2, `slowapi`, `google-genai`
- **Testing & Linting:** `pytest`, `eslint-config-next` (`next lint`), `tsc --noEmit`

## Local Development Setup

**1. Clone the repository:**
```bash
git clone https://github.com/bhavyagiya217/stratox.git
cd stratox
```

**2. Configure & run the FastAPI backend:**
```bash
pip install -r api/requirements.txt
cp api/.env.example api/.env
# Add your GEMINI_API_KEY to api/.env
uvicorn api.main:app --reload --port 8000
```

**3. Configure & run the Next.js frontend:**
```bash
npm install
# Optional: point local frontend to local backend
# set NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
npm run dev
```

**4. Run tests, lint, and production build:**
```bash
python -m pytest
npm run lint
npm run build
```
