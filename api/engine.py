from copy import deepcopy
from pathlib import Path
import re
from typing import Any, Optional

import hcl2
import yaml

DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "budget": {
        "monthly_limit_usd": None,
    },
    "security": {
        "block_on_severities": ["HIGH", "CRITICAL"],
    },
    "rules": {
        "blocked_instance_types": [],
        "required_tags": [],
        "allowed_regions": [],
    },
}

SECURITY_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "HIGH",
        "Open Ingress CIDR",
        re.compile(r"0\.0\.0\.0/0"),
        "Open CIDR 0.0.0.0/0 detected — restrict ingress to explicit trusted IP ranges or security group references.",
    ),
    (
        "HIGH",
        "Exposed SSH/RDP Port",
        re.compile(
            r"(?:\b(?:ports?|from_port|to_port|ssh|rdp)\b[^0-9\n]{0,20}(?:22|3389)\b"
            r"|\b(?:22|3389)/(?:tcp|udp)\b"
            r"|:(?:22|3389)\b)",
            re.IGNORECASE,
        ),
        "Exposed management port (SSH 22 or RDP 3389) detected — remove public exposure and use AWS SSM Session Manager, IAP, or a bastion/VPN.",
    ),
    (
        "CRITICAL",
        "Hardcoded AWS Access Key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Potential hardcoded AWS Access Key ID (AKIA...) detected — revoke and rotate immediately, and use IAM roles or Secrets Manager.",
    ),
    (
        "HIGH",
        "S3 Public Read",
        re.compile(
            r"(?:\bpublic-read(?:-write)?\b"
            r"|\b(?:public_access_block|block_public_acls|block_public_policy|restrict_public_buckets)\s*[:=]\s*false\b)",
            re.IGNORECASE,
        ),
        "Public S3 bucket configuration detected (public-read ACL or Public Access Block disabled) — enforce S3 Block Public Access.",
    ),
    (
        "HIGH",
        "Insecure RDS Configuration",
        re.compile(
            r"(?:\bpublic(?:ly)?_accessible\s*[:=]\s*true\b"
            r"|\bstorage_encrypted\s*[:=]\s*false\b)",
            re.IGNORECASE,
        ),
        "Insecure RDS configuration detected (publicly accessible or storage encryption disabled) — set publicly_accessible = false and storage_encrypted = true.",
    ),
)

# Monthly USD reference pricing (us-east-1 On-Demand, 730 hours/month)
SKU_MONTHLY_COSTS: dict[str, float] = {
    "t3.medium": 30.37,
    "m5.large": 70.08,
    "m5.2xlarge": 280.32,
    "db.r5.large": 182.50,
}

STORAGE_GB_MONTHLY_COSTS: dict[str, float] = {
    "gp2": 0.10,
    "gp3": 0.08,
}

RESOURCE_TYPE_MONTHLY_COSTS: dict[str, tuple[str, float]] = {
    "aws_eip": ("elastic-ip", 3.65),
    "aws_nat_gateway": ("nat-gateway", 32.85),
    "aws_eks_cluster": ("eks-control-plane", 73.00),
    "google_container_cluster": ("gke-control-plane", 73.00),
    "azurerm_kubernetes_cluster": ("aks-control-plane", 0.0),
}

# Reference monthly USD pricing anchors (us-east-1 On-Demand, 730 hours/month)
PRICING_ANCHORS: tuple[tuple[str, float, re.Pattern[str], str], ...] = (
    (
        "t3.medium",
        30.37,
        re.compile(r"\bt3\.medium\b", re.IGNORECASE),
        "t3.medium (2 vCPU, 4 GiB, Linux us-east-1 On-Demand): ~$30.37/mo ($0.0416/hr × 730h).",
    ),
    (
        "m5.large",
        70.08,
        re.compile(r"\bm5\.large\b", re.IGNORECASE),
        "m5.large (2 vCPU, 8 GiB, Linux us-east-1 On-Demand): ~$70.08/mo ($0.096/hr × 730h).",
    ),
    (
        "m5.2xlarge",
        280.32,
        re.compile(r"\bm5\.2xlarge\b", re.IGNORECASE),
        "m5.2xlarge (8 vCPU, 32 GiB, Linux us-east-1 On-Demand): ~$280.32/mo ($0.384/hr × 730h); right-sizing or Compute Savings Plans can cut cost ~20-40%.",
    ),
    (
        "db.r5.large",
        182.50,
        re.compile(r"\bdb\.r5\.large\b", re.IGNORECASE),
        "db.r5.large (RDS Postgres/MySQL, 2 vCPU, 16 GiB, Single-AZ us-east-1 On-Demand): ~$182.50/mo ($0.25/hr × 730h; ~$365.00/mo Multi-AZ).",
    ),
    (
        "gp2",
        0.0,
        re.compile(r"\bgp2\b", re.IGNORECASE),
        "AWS EBS gp2: $0.10/GB-mo (migrating to gp3 at $0.08/GB-mo saves 20% with 3,000 baseline IOPS included).",
    ),
    (
        "elastic-ip",
        3.65,
        re.compile(r"\b(?:elastic\s+ips?|eips?|aws_eip)\b", re.IGNORECASE),
        "Idle/Unattached AWS Elastic IP: $3.65/mo ($0.005/hr × 730h) per unattached IP address.",
    ),
    (
        "nat-gateway",
        32.85,
        re.compile(r"\b(?:nat\s+gateways?|nat_gateway|aws_nat_gateway)\b", re.IGNORECASE),
        "AWS NAT Gateway: ~$32.85/mo fixed hourly cost ($0.045/hr × 730h) per AZ plus $0.045/GB data processing.",
    ),
    (
        "k8s-control-plane",
        73.00,
        re.compile(r"\b(?:eks|gke|aks|aws_eks_cluster)\b", re.IGNORECASE),
        "Managed Kubernetes control plane: AWS EKS $73.00/mo ($0.10/hr); GCP GKE $73.00/mo (1 zonal cluster free on Standard); Azure AKS $0.00/mo Free tier or $73.00/mo Uptime SLA Standard.",
    ),
)

_AKIA_PATTERN = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_INSTANCE_KEYS = frozenset({"instance_type", "instance_class", "machine_type", "vm_size", "node_type"})
_PUBLIC_BLOCK_FALSE_KEYS = frozenset({
    "public_access_block",
    "block_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
})


def _unquote(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if len(stripped) >= 2 and (
            (stripped[0] == '"' and stripped[-1] == '"')
            or (stripped[0] == "'" and stripped[-1] == "'")
        ):
            return stripped[1:-1]
        return stripped
    return value


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _extract_tag_keys(raw_tags: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(raw_tags, dict):
        for raw_key in raw_tags.keys():
            if raw_key == "__is_block__":
                continue
            cleaned = str(_unquote(raw_key)).strip().lower()
            if cleaned:
                keys.append(cleaned)
    elif isinstance(raw_tags, list):
        for entry in raw_tags:
            keys.extend(_extract_tag_keys(entry))
    return _dedupe(keys)


def _walk_hcl_block(
    node: Any,
    resource_id: str,
    instance_types: list[str],
    storage_types: list[str],
    risky_attributes: list[str],
    structured_flags: list[dict[str, str]],
    flat_attrs: dict[str, Any],
    resource_tags: list[str],
) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_hcl_block(
                item,
                resource_id,
                instance_types,
                storage_types,
                risky_attributes,
                structured_flags,
                flat_attrs,
                resource_tags,
            )
        return
    if not isinstance(node, dict):
        return

    for raw_key, raw_val in node.items():
        if raw_key == "__is_block__":
            continue
        key = str(_unquote(raw_key))

        if key in {"tags", "tags_all"}:
            resource_tags.extend(_extract_tag_keys(raw_val))
            continue

        if isinstance(raw_val, (dict, list)):
            if isinstance(raw_val, list):
                unquoted_items = [_unquote(v) for v in raw_val]
                if key in {"cidr_blocks", "ipv6_cidr_blocks"}:
                    for cidr in unquoted_items:
                        if cidr in {"0.0.0.0/0", "::/0"}:
                            detail = f'{resource_id}: {key} includes "{cidr}"'
                            risky_attributes.append(detail)
                            structured_flags.append({
                                "severity": "HIGH",
                                "rule": "Open Ingress CIDR",
                                "detail": detail,
                            })
                for item in raw_val:
                    if isinstance(item, (dict, list)):
                        _walk_hcl_block(
                            item,
                            resource_id,
                            instance_types,
                            storage_types,
                            risky_attributes,
                            structured_flags,
                            flat_attrs,
                            resource_tags,
                        )
            else:
                _walk_hcl_block(
                    raw_val,
                    resource_id,
                    instance_types,
                    storage_types,
                    risky_attributes,
                    structured_flags,
                    flat_attrs,
                    resource_tags,
                )
            continue

        val = _unquote(raw_val)
        if key not in flat_attrs:
            flat_attrs[key] = val

        if key in _INSTANCE_KEYS and isinstance(val, str) and val:
            instance_types.append(val)
        elif key in {"volume_type", "type"} and isinstance(val, str) and val.lower() in STORAGE_GB_MONTHLY_COSTS:
            storage_types.append(val)

        if key == "acl" and isinstance(val, str) and val.lower() in {"public-read", "public-read-write"}:
            detail = f'{resource_id}: acl = "{val}"'
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "S3 Public Read",
                "detail": detail,
            })
        elif key in _PUBLIC_BLOCK_FALSE_KEYS and val is False:
            detail = f"{resource_id}: {key} = false"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "S3 Public Access Block Disabled",
                "detail": detail,
            })
        elif key in {"publicly_accessible", "public_accessible"} and val is True:
            detail = f"{resource_id}: {key} = true"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "RDS Publicly Accessible",
                "detail": detail,
            })
        elif key in {"storage_encrypted", "encrypted"} and val is False:
            detail = f"{resource_id}: {key} = false"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "Unencrypted Storage",
                "detail": detail,
            })
        elif key in {"from_port", "to_port", "port"} and str(val) in {"22", "3389"}:
            detail = f"{resource_id}: {key} = {val}"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "Exposed SSH/RDP Port",
                "detail": detail,
            })
        elif key in {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ip"} and val in {"0.0.0.0/0", "::/0"}:
            detail = f'{resource_id}: {key} = "{val}"'
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "Open Ingress CIDR",
                "detail": detail,
            })
        elif isinstance(val, str) and _AKIA_PATTERN.search(val):
            detail = f"{resource_id}: potential hardcoded AWS Access Key ID in {key}"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "CRITICAL",
                "rule": "Hardcoded AWS Access Key",
                "detail": detail,
            })


def _resolve_resource_pricing(rtype: str, flat_attrs: dict[str, Any]) -> tuple[str, str, float]:
    for key in ("instance_type", "instance_class", "machine_type", "vm_size", "node_type"):
        raw_sku = flat_attrs.get(key)
        if isinstance(raw_sku, str) and raw_sku.strip():
            sku = raw_sku.strip()
            cost = SKU_MONTHLY_COSTS.get(sku.lower(), 0.0)
            return sku, "SKU", round(cost, 2)

    if rtype in RESOURCE_TYPE_MONTHLY_COSTS:
        sku, cost = RESOURCE_TYPE_MONTHLY_COSTS[rtype]
        return sku, "SKU", cost

    vol_type = flat_attrs.get("volume_type") or flat_attrs.get("type")
    if isinstance(vol_type, str) and vol_type.lower() in STORAGE_GB_MONTHLY_COSTS:
        sku = vol_type.lower()
        size_val = flat_attrs.get("size") or flat_attrs.get("allocated_storage")
        try:
            gb = float(size_val) if size_val is not None else 0.0
        except (TypeError, ValueError):
            gb = 0.0
        return sku, "SKU", round(max(0.0, gb) * STORAGE_GB_MONTHLY_COSTS[sku], 2)

    if rtype == "aws_s3_bucket":
        acl = flat_attrs.get("acl")
        return (str(acl) if acl else "s3-standard"), "Config", 0.0

    return "standard", "Config", 0.0


def parse_terraform_hcl(prompt: str) -> dict[str, Any]:
    """Parse Terraform HCL blocks when present and extract resources, tags, regions, SKUs, and risks."""
    if not prompt or not prompt.strip():
        return {}
    try:
        ast = hcl2.loads(prompt)
    except Exception:
        return {}

    if not isinstance(ast, dict) or (not ast.get("resource") and not ast.get("provider")):
        return {}

    regions: list[str] = []
    raw_providers = ast.get("provider", [])
    if isinstance(raw_providers, list):
        for pblock in raw_providers:
            if not isinstance(pblock, dict):
                continue
            for raw_pname, pbody in pblock.items():
                pname = str(_unquote(raw_pname)).lower()
                if pname == "aws" and isinstance(pbody, dict):
                    raw_region = _unquote(pbody.get("region"))
                    if isinstance(raw_region, str) and raw_region.strip():
                        regions.append(raw_region.strip())

    resources: list[dict[str, Any]] = []
    parsed_resources: list[dict[str, Any]] = []
    resource_types: list[str] = []
    instance_types: list[str] = []
    storage_types: list[str] = []
    risky_attributes: list[str] = []
    structured_flags: list[dict[str, str]] = []

    raw_resources = ast.get("resource", [])
    if isinstance(raw_resources, list):
        for block in raw_resources:
            if not isinstance(block, dict):
                continue
            for raw_rtype, instances in block.items():
                rtype = str(_unquote(raw_rtype))
                if not isinstance(instances, dict):
                    continue
                for raw_rname, body in instances.items():
                    rname = str(_unquote(raw_rname))
                    resource_id = f"{rtype}.{rname}"
                    flat_attrs: dict[str, Any] = {}
                    resource_tags: list[str] = []
                    _walk_hcl_block(
                        body,
                        resource_id,
                        instance_types,
                        storage_types,
                        risky_attributes,
                        structured_flags,
                        flat_attrs,
                        resource_tags,
                    )
                    deduped_tags = _dedupe(resource_tags)
                    sku, label, monthly_cost = _resolve_resource_pricing(rtype, flat_attrs)
                    resource_types.append(rtype)
                    resources.append({
                        "type": rtype,
                        "name": rname,
                        "attributes": flat_attrs,
                        "tags": deduped_tags,
                    })
                    parsed_resources.append({
                        "type": rtype,
                        "name": rname,
                        "sku": sku,
                        "label": label,
                        "monthly_cost": monthly_cost,
                        "tags": deduped_tags,
                    })

    deduped_regions = _dedupe(regions)
    if not resources and not deduped_regions:
        return {}

    return {
        "resources": resources,
        "parsed_resources": parsed_resources,
        "resource_types": _dedupe(resource_types),
        "instance_types": _dedupe(instance_types),
        "storage_types": _dedupe(storage_types),
        "regions": deduped_regions,
        "risky_attributes": _dedupe(risky_attributes),
        "structured_flags": structured_flags,
    }


def _normalize_str_list(raw: Any, *, lower: bool = False, upper: bool = False) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"Expected list in policy configuration, got {type(raw).__name__}.")
    result: list[str] = []
    for item in raw:
        text = str(item).strip()
        if not text:
            continue
        if lower:
            text = text.lower()
        elif upper:
            text = text.upper()
        result.append(text)
    return _dedupe(result)


def load_policy_config(config_path: Optional[str] = None) -> dict[str, Any]:
    """Load policy configuration from YAML and merge safely with defaults."""
    policy = deepcopy(DEFAULT_POLICY)
    if not config_path:
        return policy

    path = Path(config_path)
    if not path.exists():
        return policy

    try:
        raw_text = path.read_text(encoding="utf-8")
        loaded = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in policy config '{config_path}': {exc}") from exc

    if loaded is None:
        return policy
    if not isinstance(loaded, dict):
        raise ValueError(f"Policy config '{config_path}' must define a YAML mapping.")

    if "version" in loaded:
        policy["version"] = loaded["version"]

    raw_budget = loaded.get("budget")
    if raw_budget is not None:
        if not isinstance(raw_budget, dict):
            raise ValueError("Policy section 'budget' must be a mapping.")
        if "monthly_limit_usd" in raw_budget and raw_budget["monthly_limit_usd"] is not None:
            try:
                limit = float(raw_budget["monthly_limit_usd"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Policy 'budget.monthly_limit_usd' must be a number.") from exc
            if limit < 0:
                raise ValueError("Policy 'budget.monthly_limit_usd' must be non-negative.")
            policy["budget"]["monthly_limit_usd"] = limit

    raw_security = loaded.get("security")
    if raw_security is not None:
        if not isinstance(raw_security, dict):
            raise ValueError("Policy section 'security' must be a mapping.")
        if "block_on_severities" in raw_security:
            policy["security"]["block_on_severities"] = _normalize_str_list(
                raw_security.get("block_on_severities"),
                upper=True,
            )

    raw_rules = loaded.get("rules")
    if raw_rules is not None:
        if not isinstance(raw_rules, dict):
            raise ValueError("Policy section 'rules' must be a mapping.")
        if "blocked_instance_types" in raw_rules:
            policy["rules"]["blocked_instance_types"] = _normalize_str_list(
                raw_rules.get("blocked_instance_types"),
                lower=True,
            )
        if "required_tags" in raw_rules:
            policy["rules"]["required_tags"] = _normalize_str_list(
                raw_rules.get("required_tags"),
                lower=True,
            )
        if "allowed_regions" in raw_rules:
            policy["rules"]["allowed_regions"] = _normalize_str_list(
                raw_rules.get("allowed_regions"),
                lower=True,
            )

    return policy


def evaluate_policies(
    parsed_hcl: dict[str, Any],
    policy: dict[str, Any],
    file_label: str = "",
) -> list[dict[str, str]]:
    """Evaluate parsed Terraform HCL data against repo Policy-as-Code rules."""
    if not parsed_hcl or not policy:
        return []

    rules = policy.get("rules") or {}
    blocked_types = {s.lower() for s in rules.get("blocked_instance_types", [])}
    required_tags = _dedupe([str(t).strip().lower() for t in rules.get("required_tags", []) if str(t).strip()])
    allowed_regions = {str(r).strip().lower() for r in rules.get("allowed_regions", []) if str(r).strip()}

    prefix = f"{file_label} — " if file_label else ""
    violations: list[dict[str, str]] = []

    if allowed_regions:
        for region in parsed_hcl.get("regions", []):
            if str(region).strip().lower() not in allowed_regions:
                violations.append({
                    "severity": "HIGH",
                    "rule": "Disallowed Region",
                    "detail": (
                        f'{prefix}provider "aws" region "{region}" is not in allowed_regions '
                        f"({', '.join(sorted(allowed_regions))})"
                    ),
                })

    resources = parsed_hcl.get("resources") or parsed_hcl.get("parsed_resources") or []
    for res in resources:
        rtype = str(res.get("type", ""))
        rname = str(res.get("name", ""))
        attrs = res.get("attributes") or {}
        sku_candidate = (
            attrs.get("instance_type")
            or attrs.get("instance_class")
            or attrs.get("machine_type")
            or attrs.get("vm_size")
            or attrs.get("node_type")
            or (res.get("sku") if res.get("label", "SKU") == "SKU" else None)
        )
        if isinstance(sku_candidate, str) and sku_candidate.strip().lower() in blocked_types:
            violations.append({
                "severity": "HIGH",
                "rule": "Blocked Instance Type",
                "detail": f'{prefix}{rtype}.{rname}: instance type "{sku_candidate.strip()}" is blocked by policy',
            })

        if required_tags and rtype.startswith("aws_"):
            present_tags = {str(t).strip().lower() for t in res.get("tags", [])}
            missing = [tag for tag in required_tags if tag not in present_tags]
            if missing:
                violations.append({
                    "severity": "MEDIUM",
                    "rule": "Missing Required Tags",
                    "detail": f"{prefix}{rtype}.{rname}: missing required tag(s): {', '.join(missing)}",
                })

    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in violations:
        key = (item["severity"], item["rule"], item["detail"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def scan_security_rules(prompt: str, hcl_data: dict[str, Any] | None = None) -> list[str]:
    """Run deterministic regex and HCL AST checks for cloud security misconfigurations."""
    if not prompt:
        return []
    findings = [message for _, _, pattern, message in SECURITY_RULES if pattern.search(prompt)]
    parsed_hcl = parse_terraform_hcl(prompt) if hcl_data is None else hcl_data
    for risky in parsed_hcl.get("risky_attributes", []):
        findings.append(f"HCL AST Finding — {risky}")
    return _dedupe(findings)


def anchor_cloud_pricing(prompt: str, hcl_data: dict[str, Any] | None = None) -> list[str]:
    """Return reference monthly USD pricing anchors from prompt text and parsed HCL resources."""
    if not prompt:
        return []
    parsed_hcl = parse_terraform_hcl(prompt) if hcl_data is None else hcl_data
    search_parts = [prompt]
    search_parts.extend(parsed_hcl.get("resource_types", []))
    search_parts.extend(parsed_hcl.get("instance_types", []))
    search_parts.extend(parsed_hcl.get("storage_types", []))
    combined_text = " ".join(search_parts)
    anchors = [anchor for _, _, pattern, anchor in PRICING_ANCHORS if pattern.search(combined_text)]
    if parsed_hcl.get("resources"):
        summary = ", ".join(
            f"{res['type']}.{res['name']}"
            + (f" ({res['attributes']['instance_type']})" if "instance_type" in res.get("attributes", {}) else "")
            for res in parsed_hcl["resources"]
        )
        anchors.append(f"Parsed Terraform HCL resources: {summary}.")
    return _dedupe(anchors)


def build_static_audit(
    prompt: str,
    hcl_data: dict[str, Any] | None = None,
    budget_limit: float | None = None,
    initial_cost: float = 0.0,
) -> dict[str, Any]:
    """Build deterministic resource, security flag, baseline cost, and budget status payload."""
    parsed_hcl = parse_terraform_hcl(prompt) if hcl_data is None else hcl_data
    parsed_resources = list(parsed_hcl.get("parsed_resources", []))

    flags: list[dict[str, str]] = []
    seen_rules: set[str] = set()
    for flag in parsed_hcl.get("structured_flags", []):
        rule_key = f"{flag['rule']}:{flag['detail']}"
        if rule_key not in seen_rules:
            seen_rules.add(rule_key)
            flags.append(flag)

    ast_rule_names = {f["rule"] for f in flags}
    for severity, rule, pattern, detail in SECURITY_RULES:
        if pattern.search(prompt) and rule not in ast_rule_names:
            rule_key = f"{rule}:{detail}"
            if rule_key not in seen_rules:
                seen_rules.add(rule_key)
                flags.append({
                    "severity": severity,
                    "rule": rule,
                    "detail": detail,
                })

    if parsed_resources:
        baseline_cost = round(sum(float(item.get("monthly_cost", 0.0)) for item in parsed_resources), 2)
    else:
        baseline_cost = round(
            sum(cost for _, cost, pattern, _ in PRICING_ANCHORS if cost > 0 and pattern.search(prompt)),
            2,
        )

    if budget_limit is None:
        budget_status = "UNSET"
    else:
        evaluated_cost = max(baseline_cost, max(0.0, float(initial_cost)))
        budget_status = "EXCEEDED" if evaluated_cost > float(budget_limit) else "PASS"

    return {
        "parsed_resources": parsed_resources,
        "security_flags": flags,
        "deterministic_baseline_cost": baseline_cost,
        "budget_status": budget_status,
    }
