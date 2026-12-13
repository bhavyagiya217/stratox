import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import anchor_cloud_pricing, parse_terraform_hcl, scan_security_rules  # noqa: E402
import api.main as main_module  # noqa: E402
from api.main import FinOpsAnalysis, app, limiter, parse_gemini_result  # noqa: E402

client = TestClient(app)


def test_health_check_returns_ok():
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_invalid_inputs_return_422():
    limiter.reset()
    assert client.post("/analyze-infrastructure", json={"prompt": "     "}).status_code == 422
    assert client.post("/analyze-infrastructure", json={"prompt": "abc"}).status_code == 422
    assert (
        client.post(
            "/analyze-infrastructure",
            json={"prompt": "Design AWS VPC", "analysis_mode": "invalid_mode"},
        ).status_code
        == 422
    )


def test_parse_gemini_result_clamps_cost_and_computes_savings():
    markdown = "## Architecture Review\n" + ("Right-size compute nodes and switch gp2 to gp3 storage. " * 2)

    clamped = parse_gemini_result(
        SimpleNamespace(
            parsed=FinOpsAnalysis(
                analysis_output=markdown,
                initial_cost=120.0,
                optimized_cost=180.0,
                total_savings=50.0,
            )
        )
    )
    assert clamped.initial_cost == 120.0
    assert clamped.optimized_cost == 120.0
    assert clamped.total_savings == 0.0

    computed = parse_gemini_result(
        SimpleNamespace(
            parsed=FinOpsAnalysis(
                analysis_output=markdown,
                initial_cost=500.555,
                optimized_cost=300.111,
                total_savings=0.0,
            )
        )
    )
    assert computed.initial_cost == 500.56
    assert computed.optimized_cost == 300.11
    assert computed.total_savings == 200.45


def test_scan_security_rules_detects_open_cidr_and_public_read():
    snippet = 'cidr_blocks = ["0.0.0.0/0"]\nacl = "public-read"'
    findings = scan_security_rules(snippet)
    joined = " ".join(findings)
    assert "0.0.0.0/0" in joined
    assert "public-read" in joined


def test_anchor_cloud_pricing_matches_m5_2xlarge_and_gp2():
    snippet = 'instance_type = "m5.2xlarge" # 500GB gp2 EBS volume'
    anchors = anchor_cloud_pricing(snippet)
    joined = " ".join(anchors)
    assert "m5.2xlarge" in joined
    assert "gp2" in joined


def test_parse_terraform_hcl_extracts_resources_and_risks():
    tf_code = (
        'resource "aws_instance" "web" { instance_type = "m5.2xlarge" }\n'
        'resource "aws_s3_bucket" "data" { acl = "public-read" }'
    )
    parsed = parse_terraform_hcl(tf_code)
    assert "aws_instance" in parsed["resource_types"]
    assert "aws_s3_bucket" in parsed["resource_types"]
    assert "m5.2xlarge" in parsed["instance_types"]
    assert any("public-read" in item for item in parsed["risky_attributes"])
    assert parse_terraform_hcl("plain English 3-tier web app") == {}


def test_analyze_response_includes_latency_and_deterministic_hits(monkeypatch):
    limiter.reset()
    markdown = "## Shift-Left Assessment\n" + ("Downsize m5.2xlarge and remove public-read ACL. " * 2)

    class FakeModels:
        def generate_content(self, *, model, contents, config):
            return SimpleNamespace(
                parsed=FinOpsAnalysis(
                    analysis_output=markdown,
                    initial_cost=280.32,
                    optimized_cost=70.08,
                    total_savings=210.24,
                )
            )

    monkeypatch.setattr(main_module, "get_genai_client", lambda: SimpleNamespace(models=FakeModels()))
    resp = client.post(
        "/analyze-infrastructure",
        json={
            "prompt": 'resource "aws_instance" "web" { instance_type = "m5.2xlarge" } resource "aws_s3_bucket" "data" { acl = "public-read" }',
            "analysis_mode": "iac_scan",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body["latency_ms"], int) and body["latency_ms"] >= 0
    assert body["deterministic_hits"] >= 2
    assert body["model_used"] == "gemini-3.5-flash-lite"
