# Stratox — Engineering Architecture & Verification Matrix

## 1. System Overview
Stratox combines deterministic static pre-checks with structured LLM synthesis to help engineers review cloud architectures, Terraform/CloudFormation snippets, resource lists, multi-cloud tradeoffs, and security rules pre-deployment.

Rather than claiming direct cloud-account telemetry ingestion or neural Mixture-of-Experts gating, the backend runs a lightweight deterministic pre-scanner (`api/engine.py`) and grounds Google Gemini structured JSON outputs (`FinOpsAnalysis`) with reference pricing anchors and explicit validation invariants.

---

## 2. Implemented Analysis Modes & Deterministic Pre-Checks

| Mode | Identifier | Deterministic Context Added (`api/engine.py`) | Output Contract |
|:---|:---|:---|:---|
| Cloud Architecture | `design` | Security rules + SKU pricing anchors matched in prompt | Structured JSON + Markdown report |
| Shift-Left IaC Scanner | `iac_scan` | Open CIDR, SSH/RDP, public S3, RDS flags, EC2/EBS rates | Structured JSON + Markdown report |
| Zombie Resource Hunter | `zombie_hunter` | `gp2` EBS (`$0.10/GB-mo`), idle EIP (`$3.65/mo`), NAT GW anchors | Structured JSON + CLI cleanup commands |
| Multi-Cloud Compare | `multi_cloud` | EKS/GKE/AKS control plane & compute reference rates | Structured JSON + Markdown comparison |
| DevSecOps Check | `security` | Regex findings (`0.0.0.0/0`, `22`/`3389`, `AKIA...`, S3/RDS) | Structured JSON + remediation steps |

---

## 3. Reliability, Security & Resilience Controls

- **Model Fallback Chain (`api/main.py`):** Tries `gemini-3.5-flash-lite` first, then `gemini-3.1-flash-lite`, `gemini-4-hydrogen`, and `gemini-4-argon` with a strict `20,000 ms` per-model HTTP timeout and `attempts=1` (no hidden SDK retry amplification).
- **Scoped Retries:** Fails fast on non-transient `400` / auth errors; retries only on `408`/`429`/`503`/`504`, timeout exceptions, or malformed/leaked/short (`< 80` char) responses. Raises HTTP `503` if all nodes fail.
- **Rate Limiting:** `slowapi` enforces `10/minute` per client IP on `POST /analyze-infrastructure`, returning HTTP `429` JSON.
- **Input & Math Validation:** `CloudRequest` strips whitespace, enforces `5 <= len(prompt) <= 4000`, validates `analysis_mode` via `Literal`, clamps `0 <= optimized_cost <= initial_cost`, and computes `total_savings = round(max(0.0, initial_cost - optimized_cost), 2)`.
- **Frontend Safeguards (`app/page.tsx`):** Disables empty/whitespace submissions, enforces `60s` `AbortController` timeouts, renders explicit HTTP/network errors in a `role="alert"` banner, and formats Markdown/GFM tables via `react-markdown` + `remark-gfm`.

---

## 4. Automated Verification Suite

- **Backend Unit Tests (`tests/test_api.py`):**
  - `GET /` healthcheck returns `200` `{"status": "ok"}`.
  - Invalid inputs (whitespace, `< 5` chars, invalid `analysis_mode`) return `422`.
  - `parse_gemini_result` cost clamping and savings math invariants.
  - `scan_security_rules` detection of `0.0.0.0/0` and `public-read`.
  - `anchor_cloud_pricing` matching of `m5.2xlarge` and `gp2` EBS rates.
- **Frontend Checks:** `npm run lint` (`eslint-config-next`) and `npm run build` (`next build`).
