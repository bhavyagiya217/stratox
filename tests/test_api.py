import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api.engine import anchor_cloud_pricing, scan_security_rules  # noqa: E402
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
