import argparse
from pathlib import Path
import sys
from typing import Any

try:
    from api.engine import (
        build_static_audit,
        evaluate_policies,
        load_policy_config,
        parse_terraform_hcl,
    )
except ImportError:
    from engine import (
        build_static_audit,
        evaluate_policies,
        load_policy_config,
        parse_terraform_hcl,
    )

EXCLUDED_DIRS = frozenset({
    ".git",
    ".next",
    ".pytest_cache",
    ".terraform",
    ".venv",
    "__pycache__",
    "node_modules",
    "venv",
})


def collect_tf_files(target: Path) -> list[Path]:
    """Collect Terraform (.tf) files from a file or directory, excluding vendor/build directories."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    if target.is_file():
        return [target] if target.suffix == ".tf" else []
    files = [
        path
        for path in target.rglob("*.tf")
        if path.is_file() and not any(part in EXCLUDED_DIRS for part in path.parts)
    ]
    return sorted(files, key=lambda p: p.as_posix())


def resolve_policy_source(target_path: str, config_path: str | None) -> tuple[str | None, str]:
    """Resolve explicit --config or auto-discover .stratox.yml under --path or repo root."""
    if config_path is not None:
        return config_path, config_path

    root = Path(target_path)
    if root.is_dir():
        candidate = root / ".stratox.yml"
        if candidate.is_file():
            return str(candidate), candidate.as_posix()

    repo_default = Path(".stratox.yml")
    if repo_default.is_file():
        return str(repo_default), ".stratox.yml"

    return None, "defaults"


def run_static_audit(
    target_path: str = ".",
    budget: float | None = None,
    config_path: str | None = None,
) -> tuple[str, int]:
    """Scan Terraform files deterministically against policy config and return (markdown_report, exit_code)."""
    resolved_config, policy_label = resolve_policy_source(target_path, config_path)
    policy = load_policy_config(resolved_config)
    if resolved_config is not None and not Path(resolved_config).is_file():
        policy_label = f"{resolved_config} (missing; using defaults)"

    effective_budget = budget if budget is not None else policy["budget"]["monthly_limit_usd"]
    block_severities = [s.upper() for s in policy["security"]["block_on_severities"]]
    blocking_set = set(block_severities)

    root = Path(target_path)
    tf_files = collect_tf_files(root)

    base_for_rel = root.parent if root.is_file() else root
    all_resources: list[dict[str, Any]] = []
    all_findings: list[dict[str, str]] = []
    seen_findings: set[tuple[str, str, str, str]] = set()

    for tf_file in tf_files:
        try:
            rel_path = tf_file.relative_to(base_for_rel).as_posix()
        except ValueError:
            rel_path = tf_file.as_posix()

        content = tf_file.read_text(encoding="utf-8")
        hcl_data = parse_terraform_hcl(content)
        file_audit = build_static_audit(content, hcl_data=hcl_data, budget_limit=None)
        policy_violations = evaluate_policies(hcl_data, policy, file_label="")

        for resource in file_audit["parsed_resources"]:
            all_resources.append({**resource, "file": rel_path})

        for flag in file_audit["security_flags"]:
            key = ("Security", rel_path, flag["rule"], flag["detail"])
            if key not in seen_findings:
                seen_findings.add(key)
                all_findings.append({**flag, "source": "Security", "file": rel_path})

        for violation in policy_violations:
            key = ("Policy", rel_path, violation["rule"], violation["detail"])
            if key not in seen_findings:
                seen_findings.add(key)
                all_findings.append({**violation, "source": "Policy", "file": rel_path})

    total_baseline_cost = round(sum(float(item.get("monthly_cost", 0.0)) for item in all_resources), 2)
    budget_exceeded = effective_budget is not None and total_baseline_cost > effective_budget
    has_blocking_finding = any(item["severity"].upper() in blocking_set for item in all_findings)

    if budget_exceeded and has_blocking_finding:
        status_header = "## ❌ BLOCKED: Budget Exceeded & Policy/Security Violation"
    elif budget_exceeded:
        status_header = "## ❌ BLOCKED: Budget Exceeded"
    elif has_blocking_finding:
        status_header = "## ❌ BLOCKED: Policy / Security Violation"
    else:
        status_header = "## ✅ PASS: Stratox Deterministic FinOps & Policy Audit"

    budget_line = f"${effective_budget:.2f}/mo" if effective_budget is not None else "Unset"
    severities_line = ", ".join(block_severities) if block_severities else "None"

    lines = [
        "<!-- stratox-pr-audit -->",
        status_header,
        "",
        f"- **Files Scanned:** {len(tf_files)}",
        f"- **Active Policy:** `{policy_label}` (`block_on_severities`: `{severities_line}`)",
        f"- **Deterministic Baseline Cost:** ${total_baseline_cost:.2f}/mo",
        f"- **Monthly Budget Cap:** {budget_line}",
        "",
        "### Parsed Terraform Resources",
    ]

    if all_resources:
        lines.extend([
            "| Resource | SKU / Config | Monthly Cost ($/mo) |",
            "| :--- | :--- | ---: |",
        ])
        for res in all_resources:
            label = res.get("label", "SKU")
            res_name = f"`{res['file']}` — `{res['type']}.{res['name']}`"
            lines.append(
                f"| {res_name} | `{label}: {res['sku']}` | `${float(res['monthly_cost']):.2f}` |"
            )
    else:
        lines.append("_No Terraform resource blocks detected._")

    lines.extend(["", "### Security & Policy Violations"])
    if all_findings:
        lines.extend([
            "| Severity | Source | Rule | File / Detail |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in all_findings:
            lines.append(
                f"| `{item['severity']}` | `{item['source']}` | {item['rule']} | `{item['file']}` — `{item['detail']}` |"
            )
    else:
        lines.append("_No deterministic security or policy violations detected._")

    markdown = "\n".join(lines) + "\n"
    exit_code = 1 if (budget_exceeded or has_blocking_finding) else 0
    return markdown, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stratox deterministic Terraform cost, security, and Policy-as-Code PR auditor."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Directory or .tf file to audit recursively (default: .)",
    )
    parser.add_argument(
        "--budget",
        type=float,
        default=None,
        help="Optional monthly USD budget cap (overrides policy budget.monthly_limit_usd).",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional path to .stratox.yml policy configuration file.",
    )
    parser.add_argument(
        "--output-md",
        default=None,
        help="Optional file path to write the Markdown PR audit report.",
    )
    args = parser.parse_args(argv)

    if args.budget is not None and args.budget < 0:
        print("Error: --budget must be non-negative.", file=sys.stderr)
        return 2

    try:
        markdown, exit_code = run_static_audit(
            target_path=args.path,
            budget=args.budget,
            config_path=args.config,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.output_md:
        out_path = Path(args.output_md)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8")

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    print(markdown)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
