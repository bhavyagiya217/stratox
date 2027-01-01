import logging
import os
import time
from pathlib import Path
from typing import Literal, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import BaseModel, Field, ValidationError, field_validator
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

try:
    from api.engine import anchor_cloud_pricing, build_static_audit, parse_terraform_hcl, scan_security_rules
except ImportError:
    from engine import anchor_cloud_pricing, build_static_audit, parse_terraform_hcl, scan_security_rules

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

logger = logging.getLogger("stratox")
limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
app.state.limiter = limiter


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded. Maximum 10 requests per minute."},
    )


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://stratox-psi.vercel.app",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_client: genai.Client | None = None


PER_MODEL_TIMEOUT_MS = 20_000


def get_genai_client() -> Optional[genai.Client]:
    """Lazily construct the Gemini client after .env loading, returning None if unconfigured."""
    global _client
    if _client is None:
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not api_key or api_key == "your_gemini_api_key_here":
            return None
        _client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                timeout=PER_MODEL_TIMEOUT_MS,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
    return _client


AnalysisMode = Literal["design", "iac_scan", "zombie_hunter", "multi_cloud", "security"]


class CloudRequest(BaseModel):
    prompt: str = Field(..., min_length=5, max_length=4000)
    analysis_mode: AnalysisMode = "design"
    budget_limit: Optional[float] = Field(default=None, ge=0.0)

    @field_validator("prompt", mode="before")
    @classmethod
    def strip_prompt(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip()
        return value


class FinOpsAnalysis(BaseModel):
    analysis_output: str = Field(
        description="Detailed markdown architecture, cost optimization, and remediation report."
    )
    initial_cost: float = Field(
        description="Estimated monthly USD cost BEFORE optimization (>= 0.0)."
    )
    optimized_cost: float = Field(
        description="Estimated monthly USD cost AFTER applying recommendations (>= 0.0)."
    )
    total_savings: float = Field(
        description="Estimated monthly USD savings achieved (initial_cost - optimized_cost, >= 0.0)."
    )


LEAK_PHRASES = (
    "output only raw json",
    "do not include extra text outside json",
    "do not output extra text",
    "no... wait!",
    "no...wait!",
    "let's output only",
)


def parse_gemini_result(resp) -> FinOpsAnalysis:
    raw_parsed = getattr(resp, "parsed", None)
    if raw_parsed is not None:
        parsed = raw_parsed
    else:
        raw_text = (getattr(resp, "text", None) or "").strip()
        if not raw_text:
            raise ValueError("Empty response from model.")
        parsed = FinOpsAnalysis.model_validate_json(raw_text)

    output_text = (parsed.analysis_output or "").strip()
    lower_output = output_text.lower()
    if len(output_text) < 80 or any(phrase in lower_output for phrase in LEAK_PHRASES):
        raise ValueError("Model returned empty or leaked formatting output.")

    initial = round(max(0.0, float(parsed.initial_cost)), 2)
    optimized = round(min(initial, max(0.0, float(parsed.optimized_cost))), 2)
    savings = round(max(0.0, initial - optimized), 2)
    return FinOpsAnalysis(
        analysis_output=output_text,
        initial_cost=initial,
        optimized_cost=optimized,
        total_savings=savings,
    )


def _is_retryable_error(exc: Exception) -> bool:
    if isinstance(exc, (ValueError, ValidationError, TimeoutError)):
        return True
    if isinstance(exc, genai_errors.APIError):
        return exc.code in (408, 429, 503, 504)
    return any("timeout" in cls.__name__.lower() for cls in type(exc).__mro__) or "timeout" in str(exc).lower()


@app.get("/")
async def health_check():
    return {"status": "ok"}


@app.post("/analyze-infrastructure")
@limiter.limit("10/minute")
def analyze_infra(request: Request, payload: CloudRequest):
    start_time = time.perf_counter()
    mode = payload.analysis_mode

    if mode == "iac_scan":
        system_instruction = "You are a Shift-Left FinOps Architect. Analyze Terraform/CloudFormation code BEFORE deployment. Identify overprovisioned resources, predict monthly costs, and output the optimized code."
        agent_name = "IaC Pre-Deployment Scanner"
    elif mode == "zombie_hunter":
        system_instruction = "You are an AWS Zombie Hunter (FinOps). Analyze the AWS/GCP resource list. Identify orphaned, idle, or zombie resources (unattached EBS, unused IPs), calculate wasted monthly cost as total_savings (optimized_cost = 0), and provide cleanup CLI commands."
        agent_name = "Zombie Resource Hunter"
    elif mode == "multi_cloud":
        system_instruction = "You are a Cloud Economist. Compare estimated monthly costs of running the user's workload on AWS vs GCP vs Azure, recommend the cheapest cloud, and quantify monthly savings."
        agent_name = "Multi-Cloud Economist"
    elif mode == "security":
        system_instruction = "You are a Cloud Security Engineer (DevSecOps). Analyze the architecture or IaC for security risks (public buckets, 0.0.0.0/0, permissive IAM) and provide remediation steps plus cost estimates if optimization applies."
        agent_name = "DevSecOps Guardrail"
    else:
        system_instruction = "You are a Principal Cloud Architect and FinOps Engineer. Design robust AWS/GCP infrastructure and calculate realistic monthly initial_cost, optimized_cost, and total_savings whenever cost optimization or sizing reductions apply."
        agent_name = "Cloud Infrastructure Architect"

    structured_instruction = (
        f"{system_instruction} "
        "Incorporate any [Deterministic Security Pre-Scan Findings] and anchor cost estimates to any "
        "[Verified Reference Cloud Pricing Anchors] appended to the prompt. "
        "Return structured JSON with realistic monthly USD estimates for `initial_cost`, `optimized_cost`, and `total_savings` "
        "(where `total_savings = max(0.0, initial_cost - optimized_cost)`), along with the full markdown report in `analysis_output`. "
        "Never include formatting meta-commentary in `analysis_output`."
    )

    hcl_data = parse_terraform_hcl(payload.prompt)
    security_findings = scan_security_rules(payload.prompt, hcl_data=hcl_data)
    pricing_anchors = anchor_cloud_pricing(payload.prompt, hcl_data=hcl_data)
    deterministic_hits = len(security_findings) + len(pricing_anchors)

    context_sections: list[str] = []
    if security_findings:
        findings_block = "\n".join(f"- {item}" for item in security_findings)
        context_sections.append(f"[Deterministic Security Pre-Scan Findings]\n{findings_block}")
    if pricing_anchors:
        pricing_block = "\n".join(f"- {item}" for item in pricing_anchors)
        context_sections.append(f"[Verified Reference Cloud Pricing Anchors]\n{pricing_block}")

    enriched_prompt = payload.prompt
    if context_sections:
        enriched_prompt = f"{payload.prompt}\n\n" + "\n\n".join(context_sections)

    config = types.GenerateContentConfig(
        system_instruction=structured_instruction,
        response_mime_type="application/json",
        response_schema=FinOpsAnalysis,
        http_options=types.HttpOptions(
            timeout=PER_MODEL_TIMEOUT_MS,
            retry_options=types.HttpRetryOptions(attempts=1),
        ),
    )

    model_chain = [
        ("gemini-3.5-flash-lite", False),
        ("gemini-3.1-flash-lite", True),
        ("gemini-4-hydrogen", True),
        ("gemini-4-argon", True),
    ]

    try:
        client = get_genai_client()
    except HTTPException as exc:
        logger.warning("Gemini client unavailable (%s); falling back to static audit.", exc.detail)
        client = None

    if client is not None:
        for model_name, is_failover in model_chain:
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=enriched_prompt,
                    config=config,
                )
                parsed = parse_gemini_result(response)
                static_audit = build_static_audit(
                    payload.prompt,
                    hcl_data=hcl_data,
                    budget_limit=payload.budget_limit,
                    initial_cost=parsed.initial_cost,
                )
                latency_ms = int(round((time.perf_counter() - start_time) * 1000))
                return {
                    "pillar_addressed": f"{agent_name} (Failover Node)" if is_failover else agent_name,
                    "model_used": model_name,
                    "routing_node": model_name,
                    "analysis_output": parsed.analysis_output,
                    "initial_cost": parsed.initial_cost,
                    "optimized_cost": parsed.optimized_cost,
                    "savings": parsed.total_savings,
                    "total_savings": parsed.total_savings,
                    "status": "Success (Failover)" if is_failover else "Success",
                    "latency_ms": latency_ms,
                    "deterministic_hits": deterministic_hits,
                    "static_audit": static_audit,
                }
            except Exception as exc:
                logger.warning("Model %s failed (%s)", model_name, exc)
                if not _is_retryable_error(exc):
                    break

    static_audit = build_static_audit(
        payload.prompt,
        hcl_data=hcl_data,
        budget_limit=payload.budget_limit,
        initial_cost=0.0,
    )
    baseline_cost = float(static_audit["deterministic_baseline_cost"])
    latency_ms = int(round((time.perf_counter() - start_time) * 1000))
    degraded_notice = (
        "### AI Advisory Unavailable — Deterministic Static Audit Only\n\n"
        "The live AI optimization layer is currently unavailable or unconfigured. "
        "Deterministic Python HCL parsing, SKU pricing anchors, and security rule flags are shown above."
    )
    return {
        "pillar_addressed": f"{agent_name} (Static Fallback)",
        "model_used": "static-engine-only",
        "routing_node": "static-engine-only",
        "analysis_output": degraded_notice,
        "initial_cost": baseline_cost,
        "optimized_cost": baseline_cost,
        "savings": 0.0,
        "total_savings": 0.0,
        "status": "Degraded (Static Only)",
        "latency_ms": latency_ms,
        "deterministic_hits": deterministic_hits,
        "static_audit": static_audit,
    }