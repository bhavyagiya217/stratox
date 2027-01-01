import argparse
from pathlib import Path
import sys
from typing import Any

try:
    from api.engine import (
        build_static_audit,
        evaluate_policies,
        get_region_multiplier,
        load_policy_config,
        parse_terraform_hcl,
    )
except ImportError:
    from engine import (
        build_static_audit,
        evaluate_policies,
        get_region_multiplier,
        load_policy_config,
        parse_terraform_hcl,
    )

EXCLUDED_DIRS = frozenset({
    ".git",
    ".next",
    ".pytest_cache",
    ".stratox-base",
    ".terraform",
    ".venv",
    "__pycache__",
    "node_modules",
    "venv",
})


def collect_tf_files(target: Path, exclude_root: Path | None = None) -> list[Path]:
    """Collect Terraform (.tf) files from a file or directory, excluding vendor/base directories."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    resolved_target = target.resolve()
    resolved_exclude: Path | None = None
    if exclude_root is not None and exclude_root.exists():
        candidate_exclude = exclude_root.resolve()
        if resolved_target in candidate_exclude.parents:
            resolved_exclude = candidate_exclude
    if target.is_file():
        return [target] if target.suffix == ".tf" else []

    files: list[Path] = []
    for path in target.rglob("*.tf"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(target).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if resolved_exclude is not None:
            resolved_path = path.resolve()
            if resolved_path == resolved_exclude or resolved_exclude in resolved_path.parents:
                continue
        files.append(path)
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


def _scan_terraform_tree(
    target_path: str,
    policy: dict[str, Any],
    *,
    exclude_path: str | None = None,
) -> dict[str, Any]:
    root = Path(target_path)
    exclude_root = Path(exclude_path) if exclude_path is not None else None
    tf_files = collect_tf_files(root, exclude_root=exclude_root)

    file_contents: list[tuple[Path, str, str]] = []
    discovered_regions: list[str] = []
    for tf_file in tf_files:
        rel_path = tf_file.name if root.is_file() else tf_file.relative_to(root).as_posix()
        content = tf_file.read_text(encoding="utf-8-sig")
        file_contents.append((tf_file, rel_path, content))
        initial_hcl = parse_terraform_hcl(content)
        discovered_regions.extend(initial_hcl.get("regions", []))

    repo_default_region = discovered_regions[0] if discovered_regions else None
    all_resources: list[dict[str, Any]] = []
    all_findings: list[dict[str, str]] = []
    seen_findings: set[tuple[str, str, str, str]] = set()
    regions_seen: dict[str, float] = {}
    pricing_sources: set[str] = set()
    pricing_as_of_values: list[str] = []

    for _, rel_path, content in file_contents:
        hcl_data = parse_terraform_hcl(content, default_region=repo_default_region)
        file_audit = build_static_audit(
            content,
            hcl_data=hcl_data,
            budget_limit=None,
            default_region=repo_default_region,
        )
        policy_violations = evaluate_policies(hcl_data, policy, file_label="")

        if hcl_data.get("parsed_resources"):
            region_name = str(file_audit.get("region", "us-east-1"))
            region_mult = float(file_audit.get("region_multiplier", 1.0) or 1.0)
            regions_seen[region_name] = region_mult
            if file_audit.get("pricing_source"):
                pricing_sources.add(str(file_audit["pricing_source"]))
            if file_audit.get("pricing_as_of"):
                pricing_as_of_values.append(str(file_audit["pricing_as_of"]))

        for resource in file_audit["parsed_resources"]:
            resource_key = f"{rel_path}::{resource['type']}.{resource['name']}"
            all_resources.append({
                **resource,
                "file": rel_path,
                "key": resource_key,
            })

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

    if not regions_seen:
        fallback_region, fallback_mult = get_region_multiplier(repo_default_region)
        regions_seen[fallback_region] = fallback_mult

    if not pricing_sources:
        pricing_source = "illustrative-baseline"
    elif pricing_sources == {"aws-price-list-snapshot"}:
        pricing_source = "aws-price-list-snapshot"
    elif pricing_sources == {"illustrative-baseline"}:
        pricing_source = "illustrative-baseline"
    else:
        pricing_source = "mixed-snapshot-and-baseline"

    pricing_as_of = pricing_as_of_values[0] if pricing_as_of_values else None
    total_cost = round(sum(float(item.get("monthly_cost", 0.0)) for item in all_resources), 2)
    return {
        "files_scanned": len(tf_files),
        "resources": all_resources,
        "findings": all_findings,
        "total_cost": total_cost,
        "regions_seen": regions_seen,
        "pricing_source": pricing_source,
        "pricing_as_of": pricing_as_of,
    }


def _format_signed_usd(amount: float) -> str:
    rounded = round(amount, 2)
    if rounded > 0:
        return f"+${rounded:.2f}"
    if rounded < 0:
        return f"-${abs(rounded):.2f}"
    return "$0.00"


def _format_region_basis(
    regions_seen: dict[str, float],
    pricing_source: str = "illustrative-baseline",
    pricing_as_of: str | None = None,
) -> str:
    if pricing_source == "aws-price-list-snapshot":
        parts = [f"`{region}`" for region in regions_seen]
        as_of_text = f" as of `{pricing_as_of}`" if pricing_as_of else ""
        return f"{', '.join(parts)} (AWS Price List bulk snapshot{as_of_text})"
    if pricing_source == "mixed-snapshot-and-baseline":
        parts = [f"`{region}` (`×{mult:.2f}` fallback)" for region, mult in regions_seen.items()]
        as_of_text = f" as of `{pricing_as_of}`" if pricing_as_of else ""
        return f"{', '.join(parts)} (mixed AWS snapshot{as_of_text} + illustrative `us-east-1` baseline)"
    parts = [f"`{region}` (`×{mult:.2f}`)" for region, mult in regions_seen.items()]
    return (
        f"{', '.join(parts)} "
        "(illustrative baseline multipliers relative to `us-east-1`; not live AWS Price List quotes)"
    )


def _compute_cost_delta(
    base_resources: list[dict[str, Any]],
    head_resources: list[dict[str, Any]],
) -> dict[str, Any]:
    base_map = {res["key"]: res for res in base_resources}
    head_map = {res["key"]: res for res in head_resources}
    changes: list[dict[str, Any]] = []
    unchanged_count = 0

    for key in sorted(set(base_map) | set(head_map)):
        base_item = base_map.get(key)
        head_item = head_map.get(key)

        if base_item is None and head_item is not None:
            head_cost = float(head_item.get("monthly_cost", 0.0))
            head_label = head_item.get("label", "SKU")
            changes.append({
                "change": "ADDED",
                "key": key,
                "transition": f"— → `{head_label}: {head_item['sku']}` (${head_cost:.2f}/mo)",
                "delta": round(head_cost, 2),
            })
        elif head_item is None and base_item is not None:
            base_cost = float(base_item.get("monthly_cost", 0.0))
            base_label = base_item.get("label", "SKU")
            changes.append({
                "change": "REMOVED",
                "key": key,
                "transition": f"`{base_label}: {base_item['sku']}` (${base_cost:.2f}/mo) → Removed",
                "delta": round(-base_cost, 2),
            })
        elif base_item is not None and head_item is not None:
            base_cost = round(float(base_item.get("monthly_cost", 0.0)), 2)
            head_cost = round(float(head_item.get("monthly_cost", 0.0)), 2)
            base_sig = (
                base_cost,
                base_item.get("sku"),
                base_item.get("label", "SKU"),
                base_item.get("region", "us-east-1"),
            )
            head_sig = (
                head_cost,
                head_item.get("sku"),
                head_item.get("label", "SKU"),
                head_item.get("region", "us-east-1"),
            )
            if base_sig != head_sig:
                base_label = base_item.get("label", "SKU")
                head_label = head_item.get("label", "SKU")
                b_reg = base_item.get("region", "us-east-1")
                h_reg = head_item.get("region", "us-east-1")
                region_changed = b_reg != h_reg
                b_desc = (
                    f"`{base_label}: {base_item['sku']}` ({b_reg}, ${base_cost:.2f}/mo)"
                    if region_changed
                    else f"`{base_label}: {base_item['sku']}` (${base_cost:.2f}/mo)"
                )
                h_desc = (
                    f"`{head_label}: {head_item['sku']}` ({h_reg}, ${head_cost:.2f}/mo)"
                    if region_changed
                    else f"`{head_label}: {head_item['sku']}` (${head_cost:.2f}/mo)"
                )
                changes.append({
                    "change": "MODIFIED",
                    "key": key,
                    "transition": f"{b_desc} → {h_desc}",
                    "delta": round(head_cost - base_cost, 2),
                })
            else:
                unchanged_count += 1

    base_total = round(sum(float(item.get("monthly_cost", 0.0)) for item in base_resources), 2)
    head_total = round(sum(float(item.get("monthly_cost", 0.0)) for item in head_resources), 2)
    return {
        "base_total": base_total,
        "head_total": head_total,
        "cost_delta": round(head_total - base_total, 2),
        "changes": changes,
        "unchanged_count": unchanged_count,
    }


def run_static_audit(
    target_path: str = ".",
    budget: float | None = None,
    config_path: str | None = None,
    base_path: str | None = None,
) -> tuple[str, int]:
    """Scan Terraform files deterministically against policy config and return (markdown_report, exit_code)."""
    resolved_config, policy_label = resolve_policy_source(target_path, config_path)
    policy = load_policy_config(resolved_config)
    if resolved_config is not None and not Path(resolved_config).is_file():
        policy_label = f"{resolved_config} (missing; using defaults)"

    effective_budget = budget if budget is not None else policy["budget"]["monthly_limit_usd"]
    block_severities = [s.upper() for s in policy["security"]["block_on_severities"]]
    blocking_set = set(block_severities)

    head_scan = _scan_terraform_tree(target_path, policy, exclude_path=base_path)
    base_scan = _scan_terraform_tree(base_path, policy) if base_path is not None else None

    all_resources = head_scan["resources"]
    all_findings = head_scan["findings"]
    total_baseline_cost = head_scan["total_cost"]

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

    pricing_source = str(head_scan.get("pricing_source", "illustrative-baseline"))
    pricing_as_of = head_scan.get("pricing_as_of")
    as_of_line = f" (as of `{pricing_as_of}`)" if pricing_as_of else ""

    lines = [
        "<!-- stratox-pr-audit -->",
        status_header,
        "",
        f"- **Files Scanned:** {head_scan['files_scanned']}",
        f"- **Active Policy:** `{policy_label}` (`block_on_severities`: `{severities_line}`)",
        f"- **Deterministic Baseline Cost:** ${total_baseline_cost:.2f}/mo",
        f"- **Monthly Budget Cap:** {budget_line}",
        f"- **Pricing Source:** `{pricing_source}`{as_of_line}",
        f"- **Pricing Basis:** {_format_region_basis(head_scan['regions_seen'], pricing_source=pricing_source, pricing_as_of=pricing_as_of)}",
    ]

    if base_scan is not None:
        delta_info = _compute_cost_delta(base_scan["resources"], all_resources)
        lines.append(
            f"- **PR Cost Delta:** {_format_signed_usd(delta_info['cost_delta'])}/mo "
            f"(Base: ${delta_info['base_total']:.2f}/mo → Head: ${delta_info['head_total']:.2f}/mo)"
        )
        lines.extend(["", "### Cost Delta Breakdown"])
        if delta_info["changes"]:
            lines.extend([
                "| Change | Resource | Base → Head | Monthly Delta ($/mo) |",
                "| :--- | :--- | :--- | ---: |",
            ])
            for ch in delta_info["changes"]:
                lines.append(
                    f"| `{ch['change']}` | `{ch['key']}` | {ch['transition']} | `{_format_signed_usd(ch['delta'])}` |"
                )
        else:
            lines.append("_No cost changes detected._")
        if delta_info["unchanged_count"] > 0:
            lines.append("")
            lines.append(f"_{delta_info['unchanged_count']} unchanged resource(s) omitted._")

    lines.extend(["", "### Parsed Terraform Resources"])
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
        "--base-path",
        default=None,
        help="Optional directory or .tf file for base branch comparison to compute PR cost delta.",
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
            base_path=args.base_path,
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
