import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from api import db as db_module  # noqa: E402
from api.engine import (  # noqa: E402
    NAT_GATEWAY_MONTHLY_USD,
    anchor_cloud_pricing,
    build_static_audit,
    evaluate_policies,
    load_policy_config,
    parse_terraform_hcl,
    reset_pricing_snapshot_cache,
    scan_security_rules,
)
import api.main as main_module  # noqa: E402
from api.main import FinOpsAnalysis, app, limiter, parse_gemini_result  # noqa: E402
from scripts.sync_aws_pricing import sync_aws_pricing  # noqa: E402

client = TestClient(app)


@pytest.fixture(autouse=True)
def _isolated_sqlite_and_snapshot_cache(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("STRATOX_SQLITE_PATH", str(tmp_path / "test_stratox.db"))
    db_module._INITIALIZED_TARGETS.clear()
    reset_pricing_snapshot_cache()
    yield
    db_module._INITIALIZED_TARGETS.clear()
    reset_pricing_snapshot_cache()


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


def test_policy_blocks_blocked_instance_type_even_when_budget_is_high(tmp_path):
    tf_file = tmp_path / "blocked_sku.tf"
    tf_file.write_text(
        'resource "aws_db_instance" "big" {\n'
        '  instance_class = "db.r5.12xlarge"\n'
        '  tags = {\n'
        '    owner = "platform"\n'
        '    env   = "prod"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    policy_file = tmp_path / ".stratox.yml"
    policy_file.write_text(
        "version: 1\n"
        "security:\n"
        "  block_on_severities: [HIGH, CRITICAL]\n"
        "rules:\n"
        "  blocked_instance_types: [m5.2xlarge, db.r5.12xlarge]\n"
        "  required_tags: [owner, env]\n",
        encoding="utf-8",
    )
    output_md = tmp_path / "blocked_sku_report.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            str(policy_file),
            "--budget",
            "5000",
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
    assert "BLOCKED" in report
    assert "Blocked Instance Type" in report
    assert "`HIGH`" in report


def test_policy_blocks_disallowed_aws_region(tmp_path):
    tf_file = tmp_path / "bad_region.tf"
    tf_file.write_text(
        'provider "aws" {\n'
        '  region = "eu-west-3"\n'
        '}\n'
        'resource "aws_instance" "app" {\n'
        '  instance_type = "t3.medium"\n'
        '  tags = {\n'
        '    owner = "finops"\n'
        '    env   = "staging"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    output_md = tmp_path / "region_report.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            ".stratox.yml",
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
    assert "BLOCKED" in report
    assert "Disallowed Region" in report
    assert "eu-west-3" in report


def test_policy_missing_required_tags_warns_medium_and_blocks_when_configured(tmp_path):
    tf_file = tmp_path / "missing_tags.tf"
    tf_file.write_text(
        'provider "aws" {\n'
        '  region = "us-east-1"\n'
        '}\n'
        'resource "aws_instance" "untagged" {\n'
        '  instance_type = "t3.medium"\n'
        '}\n',
        encoding="utf-8",
    )

    # Default .stratox.yml blocks only HIGH & CRITICAL -> MEDIUM warning passes (exit 0)
    warn_md = tmp_path / "warn_report.md"
    proc_warn = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            ".stratox.yml",
            "--output-md",
            str(warn_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_warn.returncode == 0
    warn_report = warn_md.read_text(encoding="utf-8")
    assert "PASS" in warn_report
    assert "Missing Required Tags" in warn_report
    assert "`MEDIUM`" in warn_report

    # Adding MEDIUM to block_on_severities causes exit code 1
    strict_policy = tmp_path / "strict.yml"
    strict_policy.write_text(
        "version: 1\n"
        "budget:\n"
        "  monthly_limit_usd: 200.0\n"
        "security:\n"
        "  block_on_severities: [MEDIUM, HIGH, CRITICAL]\n"
        "rules:\n"
        "  required_tags: [owner, env]\n",
        encoding="utf-8",
    )
    strict_md = tmp_path / "strict_report.md"
    proc_strict = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            str(strict_policy),
            "--output-md",
            str(strict_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_strict.returncode == 1
    assert "BLOCKED" in strict_md.read_text(encoding="utf-8")


def test_cli_budget_flag_overrides_policy_monthly_limit(tmp_path):
    tf_file = tmp_path / "override.tf"
    tf_file.write_text(
        'resource "aws_instance" "web" {\n'
        '  instance_type = "m5.large"\n'
        '  tags = {\n'
        '    owner = "finops"\n'
        '    env   = "prod"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    policy_file = tmp_path / "tight.yml"
    policy_file.write_text(
        "version: 1\n"
        "budget:\n"
        "  monthly_limit_usd: 50.0\n"
        "security:\n"
        "  block_on_severities: [HIGH, CRITICAL]\n",
        encoding="utf-8",
    )

    # Without --budget, $70.08 exceeds policy's $50.00 -> blocked (1)
    blocked_md = tmp_path / "blocked.md"
    proc_blocked = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            str(policy_file),
            "--output-md",
            str(blocked_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_blocked.returncode == 1
    assert "BLOCKED" in blocked_md.read_text(encoding="utf-8")

    # Explicit --budget 100 overrides policy's $50.00 -> passes (0)
    pass_md = tmp_path / "pass.md"
    proc_pass = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(tf_file),
            "--config",
            str(policy_file),
            "--budget",
            "100",
            "--output-md",
            str(pass_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_pass.returncode == 0
    assert "PASS" in pass_md.read_text(encoding="utf-8")
    assert "$100.00/mo" in pass_md.read_text(encoding="utf-8")


def test_load_policy_config_rejects_malformed_yaml(tmp_path):
    bad_yaml = tmp_path / "bad.yml"
    bad_yaml.write_text("budget:\n  monthly_limit_usd: [unclosed\n", encoding="utf-8")
    try:
        load_policy_config(str(bad_yaml))
        raise AssertionError("Expected ValueError on malformed YAML")
    except ValueError as exc:
        assert "Invalid YAML" in str(exc)

    parsed_hcl = parse_terraform_hcl(
        'provider "aws" { region = "us-east-1" }\n'
        'resource "aws_instance" "ok" {\n'
        '  instance_type = "t3.medium"\n'
        '  tags = { owner = "team", env = "dev" }\n'
        '}\n'
    )
    assert parsed_hcl["regions"] == ["us-east-1"]
    assert parsed_hcl["resources"][0]["tags"] == ["owner", "env"]
    assert evaluate_policies(parsed_hcl, load_policy_config(".stratox.yml")) == []


def test_rds_multi_az_and_security_flags(monkeypatch):
    tf_code = (
        'resource "aws_db_instance" "primary" {\n'
        '  instance_class      = "db.r5.large"\n'
        '  allocated_storage   = 100\n'
        '  storage_type        = "gp3"\n'
        '  multi_az            = true\n'
        '  publicly_accessible = true\n'
        '  storage_encrypted   = false\n'
        '}\n'
        'resource "aws_db_instance" "micro" {\n'
        '  instance_class = "db.t3.micro"\n'
        '}\n'
    )
    # Real AWS MySQL us-east-1 snapshot rate: db.r5.large ($175.20) + 100*gp3 ($8.00) * 2 = $366.40
    snap_audit = build_static_audit(tf_code)
    snap_resources = {f"{r['type']}.{r['name']}": r for r in snap_audit["parsed_resources"]}
    assert snap_resources["aws_db_instance.primary"]["label"] == "SKU"
    assert snap_resources["aws_db_instance.primary"]["sku"] == "db.r5.large"
    assert snap_resources["aws_db_instance.primary"]["monthly_cost"] == 366.40
    assert snap_resources["aws_db_instance.micro"]["monthly_cost"] == 12.41
    assert snap_audit["pricing_source"] == "aws-price-list-snapshot"

    # Hardcoded fallback baseline rate when snapshot is disabled: ($182.50 + $8.00) * 2 = $381.00
    monkeypatch.setenv("STRATOX_PRICING_SNAPSHOT_PATH", "")
    fallback_audit = build_static_audit(tf_code)
    resources = {f"{r['type']}.{r['name']}": r for r in fallback_audit["parsed_resources"]}
    assert resources["aws_db_instance.primary"]["monthly_cost"] == 381.00
    assert fallback_audit["pricing_source"] == "illustrative-baseline"
    flag_rules = {(f["severity"], f["rule"]) for f in fallback_audit["security_flags"]}
    assert ("HIGH", "RDS Publicly Accessible") in flag_rules
    assert ("HIGH", "Unencrypted Storage") in flag_rules


def test_ebs_volume_gp2_gp3_and_variable_size_handling():
    tf_code = (
        'resource "aws_ebs_volume" "legacy" {\n'
        '  size = 100\n'
        '}\n'
        'resource "aws_ebs_volume" "fast" {\n'
        '  type = "gp3"\n'
        '  size = 200\n'
        '}\n'
        'resource "aws_ebs_volume" "dynamic_vol" {\n'
        '  type = "gp2"\n'
        '  size = var.ebs_size\n'
        '}\n'
        'resource "aws_ebs_volume" "unset_vol" {\n'
        '  type = "gp3"\n'
        '}\n'
    )
    audit = build_static_audit(tf_code)
    resources = {r["name"]: r for r in audit["parsed_resources"]}
    assert resources["legacy"]["label"] == "Config"
    assert resources["legacy"]["monthly_cost"] == 10.00
    assert "gp2" in resources["legacy"]["sku"]
    assert resources["fast"]["label"] == "Config"
    assert resources["fast"]["monthly_cost"] == 16.00
    assert "gp3" in resources["fast"]["sku"]
    assert resources["dynamic_vol"]["label"] == "Config"
    assert resources["dynamic_vol"]["monthly_cost"] == 0.0
    assert "unset/variable" in resources["dynamic_vol"]["sku"]
    assert resources["unset_vol"]["label"] == "Config"
    assert resources["unset_vol"]["monthly_cost"] == 0.0


def test_nat_gateway_reuses_monthly_constant():
    tf_code = (
        'resource "aws_nat_gateway" "nat" {\n'
        '  allocation_id = "eipalloc-123456"\n'
        '  subnet_id     = "subnet-123456"\n'
        '}\n'
    )
    audit = build_static_audit(tf_code)
    assert len(audit["parsed_resources"]) == 1
    nat = audit["parsed_resources"][0]
    assert nat["label"] == "SKU"
    assert nat["monthly_cost"] == NAT_GATEWAY_MONTHLY_USD == 32.85


def test_security_group_ast_port_ranges_without_duplicate_spam():
    tf_high = (
        'resource "aws_security_group" "admin_db" {\n'
        '  ingress {\n'
        '    from_port   = 22\n'
        '    to_port     = 22\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '  ingress {\n'
        '    from_port   = 3000\n'
        '    to_port     = 4000\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '}\n'
    )
    audit_high = build_static_audit(tf_high)
    sg_flags = audit_high["security_flags"]
    assert len(sg_flags) == 1
    assert sg_flags[0]["severity"] == "HIGH"
    assert sg_flags[0]["rule"] == "Open Security Group"
    assert "22 (SSH)" in sg_flags[0]["detail"]
    assert "3306 (MySQL)" in sg_flags[0]["detail"]

    tf_medium = (
        'resource "aws_security_group" "web_public" {\n'
        '  ingress {\n'
        '    from_port   = 443\n'
        '    to_port     = 443\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '}\n'
    )
    audit_med = build_static_audit(tf_medium)
    assert len(audit_med["security_flags"]) == 1
    assert audit_med["security_flags"][0]["severity"] == "MEDIUM"
    assert audit_med["security_flags"][0]["rule"] == "Open Security Group"

    tf_private = (
        'resource "aws_security_group" "bastion_vpc_only" {\n'
        '  ingress {\n'
        '    from_port   = 22\n'
        '    to_port     = 22\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["10.0.0.0/8"]\n'
        '  }\n'
        '}\n'
    )
    assert build_static_audit(tf_private)["security_flags"] == []


def test_regional_price_multipliers_and_fallback(monkeypatch):
    monkeypatch.setenv("STRATOX_PRICING_SNAPSHOT_PATH", "")
    base_tf = (
        'provider "aws" { region = "us-east-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
    )
    mumbai_tf = (
        'provider "aws" { region = "ap-south-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
    )
    unlisted_tf = (
        'provider "aws" { region = "sa-east-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
    )
    us_audit = build_static_audit(base_tf)
    ap_audit = build_static_audit(mumbai_tf)
    fallback_audit = build_static_audit(unlisted_tf)

    assert us_audit["region"] == "us-east-1"
    assert us_audit["region_multiplier"] == 1.0
    assert us_audit["deterministic_baseline_cost"] == 30.37

    assert ap_audit["region"] == "ap-south-1"
    assert ap_audit["region_multiplier"] == 1.05
    assert ap_audit["deterministic_baseline_cost"] == 31.89
    assert "not live AWS Price List" in ap_audit["pricing_basis"]

    assert fallback_audit["region"] == "sa-east-1"
    assert fallback_audit["region_multiplier"] == 1.0
    assert fallback_audit["deterministic_baseline_cost"] == 30.37


def test_cli_base_path_pr_delta_and_stratox_base_exclusion(tmp_path):
    head_dir = tmp_path / "repo"
    head_dir.mkdir()
    base_dir = head_dir / ".stratox-base"
    base_dir.mkdir()

    base_tf = (
        'resource "aws_instance" "keep" {\n'
        '  instance_type = "t3.medium"\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
        'resource "aws_instance" "app" {\n'
        '  instance_type = "t3.medium"\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
        'resource "aws_ebs_volume" "old_vol" {\n'
        '  type = "gp2"\n'
        '  size = 100\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
    )
    head_tf = (
        'resource "aws_instance" "keep" {\n'
        '  instance_type = "t3.medium"\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
        'resource "aws_instance" "app" {\n'
        '  instance_type = "m5.large"\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
        'resource "aws_nat_gateway" "nat" {\n'
        '  subnet_id = "subnet-123"\n'
        '  tags = { owner = "finops", env = "prod" }\n'
        '}\n'
    )

    (base_dir / "main.tf").write_text(base_tf, encoding="utf-8")
    (head_dir / "main.tf").write_text(head_tf, encoding="utf-8")

    # Base: 30.37 (keep) + 30.37 (app) + 10.00 (old_vol) = $70.74
    # Head: 30.37 (keep) + 70.08 (app) + 32.85 (nat)     = $133.30
    # Delta: +$62.56 (+39.71 MODIFIED, +32.85 ADDED, -10.00 REMOVED)
    out_md = tmp_path / "delta_report.md"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(head_dir),
            "--base-path",
            str(base_dir),
            "--budget",
            "200",
            "--output-md",
            str(out_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc.returncode == 0
    report = out_md.read_text(encoding="utf-8")
    assert "**PR Cost Delta:** +$62.56/mo (Base: $70.74/mo → Head: $133.30/mo)" in report
    assert "### Cost Delta Breakdown" in report
    assert "| `ADDED` | `main.tf::aws_nat_gateway.nat` |" in report
    assert "| `MODIFIED` | `main.tf::aws_instance.app` |" in report
    assert "| `REMOVED` | `main.tf::aws_ebs_volume.old_vol` |" in report
    assert "`+$32.85`" in report
    assert "`+$39.71`" in report
    assert "`-$10.00`" in report
    assert "1 unchanged resource(s) omitted." in report
    # Ensure .stratox-base inside head_dir was never double-counted in Head baseline ($133.30, not $204.04)
    assert "**Deterministic Baseline Cost:** $133.30/mo" in report
    assert ".stratox-base" not in report

    # Also test negative delta formatting (-$...) using clean sibling base/head dirs
    down_base = tmp_path / "down_base"
    down_head = tmp_path / "down_head"
    down_base.mkdir()
    down_head.mkdir()
    (down_base / "main.tf").write_text(head_tf, encoding="utf-8")
    (down_head / "main.tf").write_text(base_tf, encoding="utf-8")

    out_neg_md = tmp_path / "delta_neg_report.md"
    proc_neg = subprocess.run(
        [
            sys.executable,
            "-m",
            "api.cli",
            "--path",
            str(down_head),
            "--base-path",
            str(down_base),
            "--budget",
            "200",
            "--output-md",
            str(out_neg_md),
        ],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert proc_neg.returncode == 0
    neg_report = out_neg_md.read_text(encoding="utf-8")
    assert "**PR Cost Delta:** -$62.56/mo (Base: $133.30/mo → Head: $70.74/mo)" in neg_report


def test_sync_aws_pricing_offline_fixture_and_corrupt_region_preservation(tmp_path):
    fixture_dir = tmp_path / "fixtures"
    ec2_dir = fixture_dir / "AmazonEC2"
    rds_dir = fixture_dir / "AmazonRDS"
    ec2_dir.mkdir(parents=True)
    rds_dir.mkdir(parents=True)

    ec2_fixture = {
        "formatVersion": "v1.0",
        "products": {
            "SKU_EC2": {
                "productFamily": "Compute Instance",
                "attributes": {
                    "instanceType": "t3.medium",
                    "operatingSystem": "Linux",
                    "tenancy": "Shared",
                    "preInstalledSw": "NA",
                    "capacitystatus": "Used",
                    "operation": "RunInstances",
                    "marketoption": "OnDemand",
                },
            },
            "SKU_GP3": {
                "productFamily": "Storage",
                "attributes": {
                    "volumeApiName": "gp3",
                    "usagetype": "EBS:VolumeUsage.gp3",
                    "ebsAzConfiguration": "single-az",
                },
            },
            "SKU_NAT": {
                "productFamily": "NAT Gateway",
                "attributes": {
                    "usagetype": "NatGateway-Hours",
                    "operation": "NatGateway",
                },
            },
        },
        "terms": {
            "OnDemand": {
                "SKU_EC2": {"O1": {"priceDimensions": {"R1": {"pricePerUnit": {"USD": "0.0500"}}}}},
                "SKU_GP3": {"O2": {"priceDimensions": {"R2": {"pricePerUnit": {"USD": "0.0850"}}}}},
                "SKU_NAT": {"O3": {"priceDimensions": {"R3": {"pricePerUnit": {"USD": "0.0480"}}}}},
            }
        },
    }
    rds_fixture = {
        "formatVersion": "v1.0",
        "products": {
            "SKU_RDS": {
                "productFamily": "Database Instance",
                "attributes": {
                    "instanceType": "db.r5.large",
                    "databaseEngine": "MySQL",
                    "deploymentOption": "Single-AZ",
                    "licenseModel": "No license required",
                    "usagetype": "InstanceUsage:db.r5.large",
                },
            },
        },
        "terms": {
            "OnDemand": {
                "SKU_RDS": {"O4": {"priceDimensions": {"R4": {"pricePerUnit": {"USD": "0.2600"}}}}},
            }
        },
    }
    (ec2_dir / "us-east-1.json").write_text(json.dumps(ec2_fixture), encoding="utf-8")
    (rds_dir / "us-east-1.json").write_text(json.dumps(rds_fixture), encoding="utf-8")
    # Corrupted fixture for ap-south-1 should warn and preserve prior snapshot values
    (ec2_dir / "ap-south-1.json").write_text("{corrupt json", encoding="utf-8")

    out_snap = tmp_path / "snapshot.json"
    prior_snapshot = {
        "schema_version": 1,
        "source": "aws-price-list-bulk",
        "generated_at": "2026-12-01T00:00:00Z",
        "currency": "USD",
        "hours_per_month": 730,
        "regions": {
            "ap-south-1": {
                "ec2": {"t3.medium": 33.33, "m5.large": 74.0, "m5.2xlarge": 295.0, "m5.24xlarge": 3540.0},
                "rds": {"db.t3.micro": 18.0, "db.t3.medium": 71.0, "db.r5.large": 197.0, "db.r5.12xlarge": 4730.0},
                "ebs_per_gb": {"gp2": 0.114, "gp3": 0.0912},
                "nat_gateway_hourly": 0.056,
            }
        },
    }
    out_snap.write_text(json.dumps(prior_snapshot), encoding="utf-8")

    snapshot, warnings = sync_aws_pricing(
        output_path=out_snap,
        input_dir=fixture_dir,
        regions=("us-east-1", "ap-south-1"),
        max_workers=1,
    )
    assert snapshot["schema_version"] == 1
    assert snapshot["hours_per_month"] == 730
    assert snapshot["currency"] == "USD"
    us = snapshot["regions"]["us-east-1"]
    assert us["ec2"]["t3.medium"] == 36.50  # 0.05 * 730
    assert us["ebs_per_gb"]["gp3"] == 0.085
    assert us["nat_gateway_hourly"] == 0.048
    assert us["rds"]["db.r5.large"] == 189.80  # 0.26 * 730
    assert us["sources"]["ec2"]["t3.medium"] == "aws-price-list-bulk"
    assert us["sources"]["ec2"]["m5.large"] == "illustrative-baseline"
    # Prior snapshot data for ap-south-1 was preserved despite corrupt file
    assert snapshot["regions"]["ap-south-1"]["ec2"]["t3.medium"] == 33.33
    assert any("ap-south-1" in w for w in warnings)


def test_engine_snapshot_loading_provenance_and_mixed_fallback(monkeypatch, tmp_path):
    snap_file = tmp_path / "custom_snap.json"
    snap_payload = {
        "schema_version": 1,
        "source": "aws-price-list-bulk",
        "generated_at": "2027-01-01T12:00:00Z",
        "currency": "USD",
        "hours_per_month": 730,
        "regions": {
            "eu-west-1": {
                "ec2": {"t3.medium": 35.0},
                "rds": {},
                "ebs_per_gb": {},
                "nat_gateway_hourly": 0.048,
            }
        },
    }
    snap_file.write_text(json.dumps(snap_payload), encoding="utf-8")
    monkeypatch.setenv("STRATOX_PRICING_SNAPSHOT_PATH", str(snap_file))

    snap_only = build_static_audit(
        'provider "aws" { region = "eu-west-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
    )
    assert snap_only["deterministic_baseline_cost"] == 35.0
    assert snap_only["pricing_source"] == "aws-price-list-snapshot"
    assert snap_only["pricing_as_of"] == "2027-01-01T12:00:00Z"

    # Combine snapshot t3.medium with baseline-only m5.large (missing from custom_snap)
    mixed = build_static_audit(
        'provider "aws" { region = "eu-west-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
        'resource "aws_instance" "worker" { instance_type = "m5.large" }\n'
    )
    # t3.medium from snapshot ($35.00) + m5.large fallback ($70.08 * 1.08 = $75.69) = $110.69
    assert mixed["deterministic_baseline_cost"] == 110.69
    assert mixed["pricing_source"] == "mixed-snapshot-and-baseline"
    assert mixed["pricing_as_of"] == "2027-01-01T12:00:00Z"

    # Unlisted region falls back purely to baseline
    unlisted = build_static_audit(
        'provider "aws" { region = "sa-east-1" }\n'
        'resource "aws_instance" "web" { instance_type = "t3.medium" }\n'
    )
    assert unlisted["pricing_source"] == "illustrative-baseline"
    assert unlisted["pricing_as_of"] is None
    assert unlisted["deterministic_baseline_cost"] == 30.37


def test_db_persistence_scan_redaction_and_policy_endpoints(monkeypatch):
    limiter.reset()
    monkeypatch.setattr(main_module, "get_genai_client", lambda: None)

    db_info = client.get("/db-status")
    assert db_info.status_code == 200
    assert db_info.json() == {"backend": "sqlite", "connected": True}

    tf_with_secret = (
        'resource "aws_instance" "web" {\n'
        '  instance_type = "m5.2xlarge"\n'
        '  user_data     = "AKIAIOSFODNN7EXAMPLE"\n'
        '}\n'
    )
    resp = client.post(
        "/analyze-infrastructure",
        json={"prompt": tf_with_secret, "analysis_mode": "iac_scan", "budget_limit": 200.0},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["persisted"] is True
    assert isinstance(body["scan_id"], str) and len(body["scan_id"]) >= 8

    scans_resp = client.get("/scans?limit=10")
    assert scans_resp.status_code == 200
    scans_data = scans_resp.json()
    assert scans_data["backend"] == "sqlite"
    assert scans_data["total_spend"] == 280.32
    assert scans_data["total_savings"] == 0.0
    assert len(scans_data["scans"]) == 1
    stored = scans_data["scans"][0]
    assert "AKIAIOSFODNN7EXAMPLE" not in stored["prompt_preview"]
    assert "[REDACTED_AWS_KEY]" in stored["prompt_preview"]
    assert stored["budget_status"] == "EXCEEDED"

    # Policy GET/PUT/422 validation
    initial_policy = client.get("/policy")
    assert initial_policy.status_code == 200
    assert initial_policy.json()["monthly_budget_usd"] is None

    bad_policy = client.put("/policy", json={"monthly_budget_usd": -10.0})
    assert bad_policy.status_code == 422

    updated_policy = client.put("/policy", json={"monthly_budget_usd": 450.5})
    assert updated_policy.status_code == 200
    assert updated_policy.json()["monthly_budget_usd"] == 450.5
    assert updated_policy.json()["persisted"] is True
    assert client.get("/policy").json()["monthly_budget_usd"] == 450.5

    # Clear scans
    cleared = client.delete("/scans")
    assert cleared.status_code == 200
    assert cleared.json()["cleared"] is True
    assert cleared.json()["deleted_count"] == 1
    after_clear = client.get("/scans?limit=10").json()
    assert after_clear["scans"] == []
    assert after_clear["total_spend"] == 0.0


def test_db_persistence_failure_degrades_gracefully(monkeypatch):
    limiter.reset()
    monkeypatch.setattr(main_module, "get_genai_client", lambda: None)

    # Point Postgres at an unreachable invalid host so save_scan fails cleanly without crashing /analyze-infrastructure
    monkeypatch.setenv("DATABASE_URL", "postgresql://bad:bad@127.0.0.1:1/nonexistent")

    resp = client.post(
        "/analyze-infrastructure",
        json={
            "prompt": 'resource "aws_instance" "web" { instance_type = "t3.medium" }',
            "analysis_mode": "iac_scan",
            "budget_limit": 100.0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["persisted"] is False
    assert body["scan_id"] is None
    assert body["static_audit"]["deterministic_baseline_cost"] == 30.37
    assert body["static_audit"]["budget_status"] == "PASS"

    status_resp = client.get("/db-status")
    assert status_resp.status_code == 200
    assert status_resp.json() == {"backend": "postgres", "connected": False}


