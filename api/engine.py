import re
from typing import Any

import hcl2

SECURITY_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"0\.0\.0\.0/0"),
        "Open CIDR 0.0.0.0/0 detected — restrict ingress to explicit trusted IP ranges or security group references.",
    ),
    (
        re.compile(
            r"(?:\b(?:ports?|from_port|to_port|ssh|rdp)\b[^0-9\n]{0,20}(?:22|3389)\b"
            r"|\b(?:22|3389)/(?:tcp|udp)\b"
            r"|:(?:22|3389)\b)",
            re.IGNORECASE,
        ),
        "Exposed management port (SSH 22 or RDP 3389) detected — remove public exposure and use AWS SSM Session Manager, IAP, or a bastion/VPN.",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Potential hardcoded AWS Access Key ID (AKIA...) detected — revoke and rotate immediately, and use IAM roles or Secrets Manager.",
    ),
    (
        re.compile(
            r"(?:\bpublic-read(?:-write)?\b"
            r"|\b(?:public_access_block|block_public_acls|block_public_policy|restrict_public_buckets)\s*[:=]\s*false\b)",
            re.IGNORECASE,
        ),
        "Public S3 bucket configuration detected (public-read ACL or Public Access Block disabled) — enforce S3 Block Public Access.",
    ),
    (
        re.compile(
            r"(?:\bpublic(?:ly)?_accessible\s*[:=]\s*true\b"
            r"|\bstorage_encrypted\s*[:=]\s*false\b)",
            re.IGNORECASE,
        ),
        "Insecure RDS configuration detected (publicly accessible or storage encryption disabled) — set publicly_accessible = false and storage_encrypted = true.",
    ),
)

# Reference monthly USD pricing anchors (us-east-1 On-Demand, 730 hours/month)
PRICING_ANCHORS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bt3\.medium\b", re.IGNORECASE),
        "t3.medium (2 vCPU, 4 GiB, Linux us-east-1 On-Demand): ~$30.37/mo ($0.0416/hr × 730h).",
    ),
    (
        re.compile(r"\bm5\.large\b", re.IGNORECASE),
        "m5.large (2 vCPU, 8 GiB, Linux us-east-1 On-Demand): ~$70.08/mo ($0.096/hr × 730h).",
    ),
    (
        re.compile(r"\bm5\.2xlarge\b", re.IGNORECASE),
        "m5.2xlarge (8 vCPU, 32 GiB, Linux us-east-1 On-Demand): ~$280.32/mo ($0.384/hr × 730h); right-sizing or Compute Savings Plans can cut cost ~20-40%.",
    ),
    (
        re.compile(r"\bdb\.r5\.large\b", re.IGNORECASE),
        "db.r5.large (RDS Postgres/MySQL, 2 vCPU, 16 GiB, Single-AZ us-east-1 On-Demand): ~$182.50/mo ($0.25/hr × 730h; ~$365.00/mo Multi-AZ).",
    ),
    (
        re.compile(r"\bgp2\b", re.IGNORECASE),
        "AWS EBS gp2: $0.10/GB-mo (migrating to gp3 at $0.08/GB-mo saves 20% with 3,000 baseline IOPS included).",
    ),
    (
        re.compile(r"\b(?:elastic\s+ips?|eips?|aws_eip)\b", re.IGNORECASE),
        "Idle/Unattached AWS Elastic IP: $3.65/mo ($0.005/hr × 730h) per unattached IP address.",
    ),
    (
        re.compile(r"\b(?:nat\s+gateways?|nat_gateway|aws_nat_gateway)\b", re.IGNORECASE),
        "AWS NAT Gateway: ~$32.85/mo fixed hourly cost ($0.045/hr × 730h) per AZ plus $0.045/GB data processing.",
    ),
    (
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


def _walk_hcl_block(
    node: Any,
    resource_id: str,
    instance_types: list[str],
    storage_types: list[str],
    risky_attributes: list[str],
    flat_attrs: dict[str, Any],
) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_hcl_block(item, resource_id, instance_types, storage_types, risky_attributes, flat_attrs)
        return
    if not isinstance(node, dict):
        return

    for raw_key, raw_val in node.items():
        if raw_key == "__is_block__":
            continue
        key = str(_unquote(raw_key))

        if isinstance(raw_val, (dict, list)):
            # Check list-valued attributes such as cidr_blocks = ["0.0.0.0/0"]
            if isinstance(raw_val, list):
                unquoted_items = [_unquote(v) for v in raw_val]
                if key in {"cidr_blocks", "ipv6_cidr_blocks"}:
                    for cidr in unquoted_items:
                        if cidr in {"0.0.0.0/0", "::/0"}:
                            risky_attributes.append(f'{resource_id}: {key} includes "{cidr}"')
                for item in raw_val:
                    if isinstance(item, (dict, list)):
                        _walk_hcl_block(item, resource_id, instance_types, storage_types, risky_attributes, flat_attrs)
            else:
                _walk_hcl_block(raw_val, resource_id, instance_types, storage_types, risky_attributes, flat_attrs)
            continue

        val = _unquote(raw_val)
        if key not in flat_attrs:
            flat_attrs[key] = val

        if key in _INSTANCE_KEYS and isinstance(val, str) and val:
            instance_types.append(val)
        elif key == "volume_type" and isinstance(val, str) and val:
            storage_types.append(val)

        if key == "acl" and isinstance(val, str) and val.lower() in {"public-read", "public-read-write"}:
            risky_attributes.append(f'{resource_id}: acl = "{val}"')
        elif key in _PUBLIC_BLOCK_FALSE_KEYS and val is False:
            risky_attributes.append(f"{resource_id}: {key} = false")
        elif key in {"publicly_accessible", "public_accessible"} and val is True:
            risky_attributes.append(f"{resource_id}: {key} = true")
        elif key in {"storage_encrypted", "encrypted"} and val is False:
            risky_attributes.append(f"{resource_id}: {key} = false")
        elif key in {"from_port", "to_port", "port"} and str(val) in {"22", "3389"}:
            risky_attributes.append(f"{resource_id}: {key} = {val}")
        elif key in {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ip"} and val in {"0.0.0.0/0", "::/0"}:
            risky_attributes.append(f'{resource_id}: {key} = "{val}"')
        elif isinstance(val, str) and _AKIA_PATTERN.search(val):
            risky_attributes.append(f"{resource_id}: potential hardcoded AWS Access Key ID in {key}")


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def parse_terraform_hcl(prompt: str) -> dict[str, Any]:
    """Parse Terraform HCL blocks when present and extract resources, SKUs, and risky attributes."""
    if not prompt or not prompt.strip():
        return {}
    try:
        ast = hcl2.loads(prompt)
    except Exception:
        return {}

    if not isinstance(ast, dict) or not ast.get("resource"):
        return {}

    resources: list[dict[str, Any]] = []
    resource_types: list[str] = []
    instance_types: list[str] = []
    storage_types: list[str] = []
    risky_attributes: list[str] = []

    raw_resources = ast.get("resource", [])
    if not isinstance(raw_resources, list):
        return {}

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
                _walk_hcl_block(body, resource_id, instance_types, storage_types, risky_attributes, flat_attrs)
                resource_types.append(rtype)
                resources.append({
                    "type": rtype,
                    "name": rname,
                    "attributes": flat_attrs,
                })

    if not resources:
        return {}

    return {
        "resources": resources,
        "resource_types": _dedupe(resource_types),
        "instance_types": _dedupe(instance_types),
        "storage_types": _dedupe(storage_types),
        "risky_attributes": _dedupe(risky_attributes),
    }


def scan_security_rules(prompt: str, hcl_data: dict[str, Any] | None = None) -> list[str]:
    """Run deterministic regex and HCL AST checks for cloud security misconfigurations."""
    if not prompt:
        return []
    findings = [message for pattern, message in SECURITY_RULES if pattern.search(prompt)]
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
    anchors = [anchor for pattern, anchor in PRICING_ANCHORS if pattern.search(combined_text)]
    if parsed_hcl.get("resources"):
        summary = ", ".join(
            f"{res['type']}.{res['name']}"
            + (f" ({res['attributes']['instance_type']})" if "instance_type" in res.get("attributes", {}) else "")
            for res in parsed_hcl["resources"]
        )
        anchors.append(f"Parsed Terraform HCL resources: {summary}.")
    return _dedupe(anchors)
