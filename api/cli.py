import argparse
from pathlib import Path
import sys
from typing import Any

try:
    from api.engine import build_static_audit, parse_terraform_hcl
except ImportError:
    from engine import build_static_audit, parse_terraform_hcl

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


def run_static_audit(target_path: str = ".", budget: float | None = None) -> tuple[str, int]:
    """Scan Terraform files deterministically and return (markdown_report, exit_code)."""
    root = Path(target_path)
    tf_files = collect_tf_files(root)

    base_for_rel = root.parent if root.is_file() else root
    all_resources: list[dict[str, Any]] = []
    all_flags: list[dict[str, str]] = []
    seen_flags: set[tuple[str, str, str]] = set()

    for tf_file in tf_files:
        try:
            rel_path = tf_file.relative_to(base_for_rel).as_posix()
        except ValueError:
            rel_path = tf_file.as_posix()

        content = tf_file.read_text(encoding="utf-8")
        hcl_data = parse_terraform_hcl(content)
        file_audit = build_static_audit(content, hcl_data=hcl_data, budget_limit=None)

        for resource in file_audit["parsed_resources"]:
            all_resources.append({**resource, "file": rel_path})

        for flag in file_audit["security_flags"]:
            key = (rel_path, flag["rule"], flag["detail"])
            if key not in seen_flags:
                seen_flags.add(key)
                all_flags.append({**flag, "file": rel_path})

    total_baseline_cost = round(sum(float(item.get("monthly_cost", 0.0)) for item in all_resources), 2)
    budget_exceeded = budget is not None and total_baseline_cost > budget
    has_high_security = any(flag["severity"] in {"CRITICAL", "HIGH"} for flag in all_flags)

    if budget_exceeded and has_high_security:
        status_header = "## ❌ BLOCKED: Budget Exceeded & High-Severity Security Risk"
    elif budget_exceeded:
        status_header = "## ❌ BLOCKED: Budget Exceeded"
    elif has_high_security:
        status_header = "## ❌ BLOCKED: High-Severity Security Risk"
    else:
        status_header = "## ✅ PASS: Stratox Deterministic FinOps Audit"

    budget_line = f"${budget:.2f}/mo" if budget is not None else "Unset"

    lines = [
        "<!-- stratox-pr-audit -->",
        status_header,
        "",
        f"- **Files Scanned:** {len(tf_files)}",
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

    lines.extend(["", "### Security Violations"])
    if all_flags:
        lines.extend([
            "| Severity | Rule | File / Detail |",
            "| :--- | :--- | :--- |",
        ])
        for flag in all_flags:
            lines.append(
                f"| `{flag['severity']}` | {flag['rule']} | `{flag['file']}` — `{flag['detail']}` |"
            )
    else:
        lines.append("_No deterministic security rule violations detected._")

    markdown = "\n".join(lines) + "\n"
    exit_code = 1 if (budget_exceeded or has_high_security) else 0
    return markdown, exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Stratox deterministic Terraform cost & security PR auditor."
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
        help="Optional monthly USD budget cap.",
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
        markdown, exit_code = run_static_audit(target_path=args.path, budget=args.budget)
    except FileNotFoundError as exc:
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
