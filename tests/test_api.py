import subprocess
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
    assert body["routing_node"] == "gemini-3.5-flash-lite"
    audit = body["static_audit"]
    assert audit["deterministic_baseline_cost"] == 280.32
    assert audit["budget_status"] == "UNSET"
    assert any(
        r["type"] == "aws_instance" and r["sku"] == "m5.2xlarge" and r["monthly_cost"] == 280.32
        for r in audit["parsed_resources"]
    )
    assert any(f["rule"] == "S3 Public Read" and f["severity"] == "HIGH" for f in audit["security_flags"])


def test_budget_limit_status_pass_and_exceeded(monkeypatch):
    limiter.reset()
    markdown = "## Shift-Left Assessment\n" + ("Downsize m5.2xlarge and review bucket policy. " * 2)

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
    tf_prompt = 'resource "aws_instance" "web" { instance_type = "m5.2xlarge" }'

    exceeded = client.post(
        "/analyze-infrastructure",
        json={"prompt": tf_prompt, "analysis_mode": "iac_scan", "budget_limit": 200.0},
    )
    assert exceeded.status_code == 200
    assert exceeded.json()["static_audit"]["budget_status"] == "EXCEEDED"

    passed = client.post(
        "/analyze-infrastructure",
        json={"prompt": tf_prompt, "analysis_mode": "iac_scan", "budget_limit": 350.0},
    )
    assert passed.status_code == 200
    assert passed.json()["static_audit"]["budget_status"] == "PASS"

    invalid_budget = client.post(
        "/analyze-infrastructure",
        json={"prompt": tf_prompt, "analysis_mode": "iac_scan", "budget_limit": -50.0},
    )
    assert invalid_budget.status_code == 422


def test_degraded_static_only_when_gemini_unavailable(monkeypatch):
    limiter.reset()
    monkeypatch.setattr(main_module, "get_genai_client", lambda: None)

    tf_prompt = (
        'resource "aws_instance" "web" { instance_type = "m5.2xlarge" }\n'
        'resource "aws_s3_bucket" "data" { acl = "public-read" }'
    )
    resp = client.post(
        "/analyze-infrastructure",
        json={"prompt": tf_prompt, "analysis_mode": "iac_scan", "budget_limit": 200.0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "Degraded (Static Only)"
    assert body["model_used"] == "static-engine-only"
    assert body["routing_node"] == "static-engine-only"
    assert body["initial_cost"] == 280.32
    assert body["optimized_cost"] == 280.32
    assert body["savings"] == 0.0
    assert body["static_audit"]["budget_status"] == "EXCEEDED"
    assert any(f["rule"] == "S3 Public Read" for f in body["static_audit"]["security_flags"])


def test_cli_blocks_noncompliant_tf_and_writes_pr_markdown(tmp_path):
    bad_tf = tmp_path / "bad_infra.tf"
    bad_tf.write_text(
        'resource "aws_instance" "web" {\n'
        '  instance_type = "m5.2xlarge"\n'
        '}\n'
        'resource "aws_s3_bucket" "data" {\n'
        '  acl = "public-read"\n'
        '}\n',
        encoding="utf-8",
    )
    output_md = tmp_path / "stratox_pr_report.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(bad_tf),
            "--budget",
            "200",
            "--output-md",
            str(output_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.returncode == 1
    report = output_md.read_text(encoding="utf-8")
    assert "<!-- stratox-pr-audit -->" in report
    assert "BLOCKED" in report
    assert "$280.32" in report
    assert "S3 Public Read" in report


def test_cli_passes_remediated_demo_infra(tmp_path):
    output_md = tmp_path / "stratox_pr_pass.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            "examples/demo_infra.tf",
            "--budget",
            "200",
            "--output-md",
            str(output_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.returncode == 0
    report = output_md.read_text(encoding="utf-8")
    assert "<!-- stratox-pr-audit -->" in report
    assert "PASS" in report
    assert "BLOCKED" not in report
    assert "$30.37" in report
