from copy import deepcopy
import json
import logging
import os
from pathlib import Path
import re
from typing import Any, Optional

import hcl2
import yaml

logger = logging.getLogger("stratox.engine")

DEFAULT_PRICING_SNAPSHOT_PATH = Path(__file__).resolve().parent.parent / "data" / "aws_pricing_snapshot.json"
_SNAPSHOT_CACHE: dict[str, Any] = {"key": None, "mtime": None, "data": None}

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

# Reference monthly USD pricing (illustrative us-east-1 On-Demand, 730 hours/month baseline;
# not live AWS Price List API quotes).
HOURS_PER_MONTH = 730
NAT_GATEWAY_HOURLY_USD = 0.045
NAT_GATEWAY_MONTHLY_USD = round(NAT_GATEWAY_HOURLY_USD * HOURS_PER_MONTH, 2)  # $32.85/mo base

SKU_MONTHLY_COSTS: dict[str, float] = {
    "t3.medium": 30.37,
    "m5.large": 70.08,
    "m5.2xlarge": 280.32,
    "m5.24xlarge": 3363.84,
    "db.t3.micro": 12.41,
    "db.t3.medium": 49.64,
    "db.r5.large": 182.50,
    "db.r5.12xlarge": 4380.00,
}

STORAGE_GB_MONTHLY_COSTS: dict[str, float] = {
    "gp2": 0.10,
    "gp3": 0.08,
}

# Illustrative regional price multipliers relative to us-east-1 (canonical 1.0 baseline).
# Unlisted regions safely fall back to 1.0. These are static estimation factors, not live AWS Price List quotes.
REGION_PRICE_MULTIPLIERS: dict[str, float] = {
    "us-east-1": 1.0,
    "us-east-2": 1.0,
    "us-west-2": 1.0,
    "us-west-1": 1.12,
    "eu-west-1": 1.08,
    "eu-west-2": 1.10,
    "eu-west-3": 1.12,
    "eu-central-1": 1.14,
    "ap-south-1": 1.05,
    "ap-southeast-1": 1.12,
    "ap-northeast-1": 1.15,
}

RESOURCE_TYPE_MONTHLY_COSTS: dict[str, tuple[str, float]] = {
    "aws_eip": ("elastic-ip", 3.65),
    "aws_nat_gateway": ("nat-gateway", NAT_GATEWAY_MONTHLY_USD),
    "aws_eks_cluster": ("eks-control-plane", 73.00),
    "google_container_cluster": ("gke-control-plane", 73.00),
    "azurerm_kubernetes_cluster": ("aks-control-plane", 0.0),
}

# Reference monthly USD pricing anchors (us-east-1 On-Demand, 730 hours/month baseline)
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
        "db.t3.micro",
        12.41,
        re.compile(r"\bdb\.t3\.micro\b", re.IGNORECASE),
        "db.t3.micro (RDS Postgres/MySQL, 2 vCPU, 1 GiB, Single-AZ us-east-1 On-Demand): ~$12.41/mo ($0.017/hr × 730h; ~$24.82/mo Multi-AZ).",
    ),
    (
        "db.t3.medium",
        49.64,
        re.compile(r"\bdb\.t3\.medium\b", re.IGNORECASE),
        "db.t3.medium (RDS Postgres/MySQL, 2 vCPU, 4 GiB, Single-AZ us-east-1 On-Demand): ~$49.64/mo ($0.068/hr × 730h; ~$99.28/mo Multi-AZ).",
    ),
    (
        "db.r5.large",
        182.50,
        re.compile(r"\bdb\.r5\.large\b", re.IGNORECASE),
        "db.r5.large (RDS Postgres/MySQL, 2 vCPU, 16 GiB, Single-AZ us-east-1 On-Demand): ~$182.50/mo ($0.25/hr × 730h; ~$365.00/mo Multi-AZ).",
    ),
    (
        "db.r5.12xlarge",
        4380.00,
        re.compile(r"\bdb\.r5\.12xlarge\b", re.IGNORECASE),
        "db.r5.12xlarge (RDS Postgres/MySQL, 48 vCPU, 384 GiB, Single-AZ us-east-1 On-Demand): ~$4,380.00/mo ($6.00/hr × 730h; ~$8,760.00/mo Multi-AZ).",
    ),
    (
        "gp2",
        0.0,
        re.compile(r"\bgp2\b", re.IGNORECASE),
        "AWS EBS gp2: $0.10/GB-mo (migrating to gp3 at $0.08/GB-mo saves 20% with 3,000 baseline IOPS included).",
    ),
    (
        "gp3",
        0.0,
        re.compile(r"\bgp3\b", re.IGNORECASE),
        "AWS EBS gp3: $0.08/GB-mo baseline storage (20% cheaper per GB than gp2 at $0.10/GB-mo).",
    ),
    (
        "elastic-ip",
        3.65,
        re.compile(r"\b(?:elastic\s+ips?|eips?|aws_eip)\b", re.IGNORECASE),
        "Idle/Unattached AWS Elastic IP: $3.65/mo ($0.005/hr × 730h) per unattached IP address.",
    ),
    (
        "nat-gateway",
        NAT_GATEWAY_MONTHLY_USD,
        re.compile(r"\b(?:nat\s+gateways?|nat_gateway|aws_nat_gateway)\b", re.IGNORECASE),
        f"AWS NAT Gateway: ~${NAT_GATEWAY_MONTHLY_USD:.2f}/mo fixed hourly cost (${NAT_GATEWAY_HOURLY_USD:.3f}/hr × {HOURS_PER_MONTH}h) per AZ plus $0.045/GB data processing.",
    ),
    (
        "k8s-control-plane",
        73.00,
        re.compile(r"\b(?:eks|gke|aks|aws_eks_cluster)\b", re.IGNORECASE),
        "Managed Kubernetes control plane: AWS EKS $73.00/mo ($0.10/hr); GCP GKE $73.00/mo (1 zonal cluster free on Standard); Azure AKS $0.00/mo Free tier or $73.00/mo Uptime SLA Standard.",
    ),
)

_SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
}
_OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
_AST_SUPERSEDES_REGEX: dict[str, set[str]] = {
    "Open Ingress CIDR": {"Open Ingress CIDR"},
    "Exposed SSH/RDP Port": {"Exposed SSH/RDP Port"},
    "Open Security Group": {"Open Ingress CIDR", "Exposed SSH/RDP Port"},
    "Hardcoded AWS Access Key": {"Hardcoded AWS Access Key"},
    "S3 Public Read": {"S3 Public Read"},
    "S3 Public Access Block Disabled": {"S3 Public Read"},
    "RDS Publicly Accessible": {"Insecure RDS Configuration"},
    "Unencrypted Storage": {"Insecure RDS Configuration"},
}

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


def _unwrap_scalar(value: Any) -> Any:
    if isinstance(value, list) and len(value) == 1:
        return _unwrap_scalar(value[0])
    return _unquote(value)


def _is_hcl_expression(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return "${" in stripped or stripped.startswith(("var.", "local.", "data.", "module."))


def _to_optional_float(value: Any) -> Optional[float]:
    scalar = _unwrap_scalar(value)
    if isinstance(scalar, bool) or scalar is None:
        return None
    if isinstance(scalar, (int, float)):
        return float(scalar)
    if isinstance(scalar, str):
        if _is_hcl_expression(scalar):
            return None
        try:
            return float(scalar)
        except ValueError:
            return None
    return None


def _to_optional_int(value: Any) -> Optional[int]:
    num = _to_optional_float(value)
    if num is None:
        return None
    return int(num) if num.is_integer() else None


def _to_optional_bool(value: Any) -> Optional[bool]:
    scalar = _unwrap_scalar(value)
    if isinstance(scalar, bool):
        return scalar
    if isinstance(scalar, str):
        low = scalar.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    return None


def reset_pricing_snapshot_cache() -> None:
    """Clear the cached AWS pricing snapshot payload (mainly for tests)."""
    _SNAPSHOT_CACHE["key"] = None
    _SNAPSHOT_CACHE["mtime"] = None
    _SNAPSHOT_CACHE["data"] = None


def get_pricing_snapshot() -> Optional[dict[str, Any]]:
    """Lazily load and cache the AWS Price List snapshot JSON when present."""
    env_override = os.getenv("STRATOX_PRICING_SNAPSHOT_PATH")
    if env_override is not None:
        trimmed = env_override.strip()
        if not trimmed:
            return None
        snapshot_path = Path(trimmed)
    else:
        snapshot_path = DEFAULT_PRICING_SNAPSHOT_PATH

    if not snapshot_path.is_file():
        return None

    try:
        resolved = str(snapshot_path.resolve())
        mtime = snapshot_path.stat().st_mtime
        if _SNAPSHOT_CACHE["key"] == resolved and _SNAPSHOT_CACHE["mtime"] == mtime:
            return _SNAPSHOT_CACHE["data"]
        loaded = json.loads(snapshot_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict) or not isinstance(loaded.get("regions"), dict):
            return None
        _SNAPSHOT_CACHE["key"] = resolved
        _SNAPSHOT_CACHE["mtime"] = mtime
        _SNAPSHOT_CACHE["data"] = loaded
        return loaded
    except Exception as exc:
        logger.warning("Unable to load AWS pricing snapshot (%s); using baseline fallback.", exc)
        return None


def get_region_multiplier(region: Optional[str]) -> tuple[str, float]:
    """Return canonical lowercase region name and illustrative pricing multiplier vs us-east-1."""
    if not isinstance(region, str) or not region.strip() or _is_hcl_expression(region):
        return "us-east-1", 1.0
    normalized = _unquote(region).strip().lower()
    return normalized, REGION_PRICE_MULTIPLIERS.get(normalized, 1.0)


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


def _normalize_cidr_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        result: list[str] = []
        for item in raw:
            val = _unwrap_scalar(item)
            if isinstance(val, str) and val.strip():
                result.append(val.strip())
        return result
    val = _unwrap_scalar(raw)
    return [val.strip()] if isinstance(val, str) and val.strip() else []


def _inspect_security_group_ingress(
    ingress_blocks: Any,
    resource_id: str,
    risky_attributes: list[str],
    structured_flags: list[dict[str, str]],
) -> int:
    blocks = ingress_blocks if isinstance(ingress_blocks, list) else [ingress_blocks]
    valid_blocks = [b for b in blocks if isinstance(b, dict)]

    high_exposures: list[str] = []
    medium_exposures: list[str] = []

    for rule in valid_blocks:
        cidrs = [
            c
            for c in (
                _normalize_cidr_list(rule.get("cidr_blocks"))
                + _normalize_cidr_list(rule.get("ipv6_cidr_blocks"))
                + _normalize_cidr_list(rule.get("cidr_ip"))
            )
            if c in _OPEN_CIDRS
        ]
        if not cidrs:
            continue

        open_cidrs_str = ", ".join(_dedupe(cidrs))
        from_port = _to_optional_int(rule.get("from_port"))
        to_port = _to_optional_int(rule.get("to_port"))
        proto_raw = _unwrap_scalar(rule.get("protocol"))
        proto = str(proto_raw).strip().lower() if proto_raw is not None else ""

        if proto in {"-1", "all"} and (from_port in (None, 0)) and (to_port in (None, 0)):
            matched = list(_SENSITIVE_PORTS.keys())
            services = ", ".join(f"{p}/{_SENSITIVE_PORTS[p]}" for p in matched)
            high_exposures.append(f"all ports ({open_cidrs_str}; covers {services})")
            continue

        if from_port is not None or to_port is not None:
            lo = from_port if from_port is not None else to_port
            hi = to_port if to_port is not None else from_port
            assert lo is not None and hi is not None
            if lo > hi:
                lo, hi = hi, lo
            port_label = str(lo) if lo == hi else f"{lo}-{hi}"
            matched = [p for p in _SENSITIVE_PORTS if lo <= p <= hi]
            if matched:
                services = ", ".join(f"{p} ({_SENSITIVE_PORTS[p]})" for p in matched)
                high_exposures.append(f"port(s) {port_label} -> {services} via {open_cidrs_str}")
            else:
                medium_exposures.append(f"port(s) {port_label} via {open_cidrs_str}")
        else:
            medium_exposures.append(f"unspecified/variable port via {open_cidrs_str}")

    if high_exposures:
        detail = f"{resource_id}: open ingress ({'; '.join(_dedupe(high_exposures))})"
        risky_attributes.append(detail)
        structured_flags.append({
            "severity": "HIGH",
            "rule": "Open Security Group",
            "detail": detail,
        })

    if medium_exposures:
        detail = f"{resource_id}: open ingress ({'; '.join(_dedupe(medium_exposures))})"
        risky_attributes.append(detail)
        structured_flags.append({
            "severity": "MEDIUM",
            "rule": "Open Security Group",
            "detail": detail,
        })

    return len(valid_blocks)


def _walk_hcl_block(
    node: Any,
    resource_id: str,
    instance_types: list[str],
    storage_types: list[str],
    risky_attributes: list[str],
    structured_flags: list[dict[str, str]],
    flat_attrs: dict[str, Any],
    resource_tags: list[str],
    *,
    is_security_group: bool = False,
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
                is_security_group=is_security_group,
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

        if is_security_group and key == "ingress":
            ingress_count = _inspect_security_group_ingress(
                raw_val,
                resource_id,
                risky_attributes,
                structured_flags,
            )
            flat_attrs["_ingress_rule_count"] = flat_attrs.get("_ingress_rule_count", 0) + ingress_count
            continue

        if is_security_group and key == "egress":
            continue

        if isinstance(raw_val, (dict, list)):
            if isinstance(raw_val, list):
                if len(raw_val) == 1 and not isinstance(raw_val[0], (dict, list)):
                    raw_val = raw_val[0]
                else:
                    unquoted_items = [_unquote(v) for v in raw_val]
                    if key in {"cidr_blocks", "ipv6_cidr_blocks"}:
                        for cidr in unquoted_items:
                            if cidr in _OPEN_CIDRS:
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
                                is_security_group=is_security_group,
                            )
                    continue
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
                    is_security_group=is_security_group,
                )
                continue

        val = _unwrap_scalar(raw_val)
        if key not in flat_attrs:
            flat_attrs[key] = val

        if key in _INSTANCE_KEYS and isinstance(val, str) and val and not _is_hcl_expression(val):
            instance_types.append(val)
        elif key in {"volume_type", "type", "storage_type"} and isinstance(val, str) and val.lower() in STORAGE_GB_MONTHLY_COSTS:
            storage_types.append(val)

        if key == "acl" and isinstance(val, str) and val.lower() in {"public-read", "public-read-write"}:
            detail = f'{resource_id}: acl = "{val}"'
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "S3 Public Read",
                "detail": detail,
            })
        elif key in _PUBLIC_BLOCK_FALSE_KEYS and _to_optional_bool(val) is False:
            detail = f"{resource_id}: {key} = false"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "S3 Public Access Block Disabled",
                "detail": detail,
            })
        elif key in {"publicly_accessible", "public_accessible"} and _to_optional_bool(val) is True:
            detail = f"{resource_id}: {key} = true"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "RDS Publicly Accessible",
                "detail": detail,
            })
        elif key in {"storage_encrypted", "encrypted"} and _to_optional_bool(val) is False:
            detail = f"{resource_id}: {key} = false"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "Unencrypted Storage",
                "detail": detail,
            })
        elif not is_security_group and key in {"from_port", "to_port", "port"} and str(val) in {"22", "3389"}:
            detail = f"{resource_id}: {key} = {val}"
            risky_attributes.append(detail)
            structured_flags.append({
                "severity": "HIGH",
                "rule": "Exposed SSH/RDP Port",
                "detail": detail,
            })
        elif not is_security_group and key in {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ip"} and val in _OPEN_CIDRS:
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


def _resolve_resource_pricing(
    rtype: str,
    flat_attrs: dict[str, Any],
    region_multiplier: float = 1.0,
    snapshot_region: Optional[dict[str, Any]] = None,
) -> tuple[str, str, float, str]:
    snap_ec2 = snapshot_region.get("ec2", {}) if isinstance(snapshot_region, dict) else {}
    snap_rds = snapshot_region.get("rds", {}) if isinstance(snapshot_region, dict) else {}
    snap_ebs = snapshot_region.get("ebs_per_gb", {}) if isinstance(snapshot_region, dict) else {}
    snap_nat_hr = snapshot_region.get("nat_gateway_hourly") if isinstance(snapshot_region, dict) else None

    if rtype == "aws_db_instance":
        raw_class = _unwrap_scalar(flat_attrs.get("instance_class"))
        has_concrete_class = (
            isinstance(raw_class, str)
            and bool(raw_class.strip())
            and not _is_hcl_expression(raw_class)
        )
        sku = raw_class.strip() if has_concrete_class else "db-instance (variable/unset)"
        label = "SKU" if has_concrete_class else "Config"

        origins: set[str] = set()
        compute_cost = 0.0
        if has_concrete_class:
            sku_key = sku.lower()
            if sku_key in snap_rds and snap_rds[sku_key] is not None:
                compute_cost = float(snap_rds[sku_key])
                origins.add("snapshot")
            elif sku_key in SKU_MONTHLY_COSTS:
                compute_cost = SKU_MONTHLY_COSTS[sku_key] * region_multiplier
                origins.add("baseline")

        raw_stype = _unwrap_scalar(flat_attrs.get("storage_type"))
        stype = (
            raw_stype.strip().lower()
            if isinstance(raw_stype, str) and raw_stype.strip() and not _is_hcl_expression(raw_stype)
            else "gp2"
        )
        allocated_gb = _to_optional_float(flat_attrs.get("allocated_storage"))
        storage_cost = 0.0
        if allocated_gb is not None and allocated_gb > 0:
            if stype in snap_ebs and snap_ebs[stype] is not None:
                storage_cost = allocated_gb * float(snap_ebs[stype])
                origins.add("snapshot")
            elif stype in STORAGE_GB_MONTHLY_COSTS:
                storage_cost = allocated_gb * STORAGE_GB_MONTHLY_COSTS[stype] * region_multiplier
                origins.add("baseline")

        total_cost = compute_cost + storage_cost
        if _to_optional_bool(flat_attrs.get("multi_az")) is True:
            total_cost *= 2.0

        if not origins:
            origin = "unpriced"
        elif origins == {"snapshot"}:
            origin = "snapshot"
        elif origins == {"baseline"}:
            origin = "baseline"
        else:
            origin = "mixed"
        return sku, label, round(total_cost, 2), origin

    if rtype == "aws_ebs_volume":
        raw_type = _unwrap_scalar(flat_attrs.get("type") or flat_attrs.get("volume_type"))
        vol_type = (
            raw_type.strip().lower()
            if isinstance(raw_type, str) and raw_type.strip() and not _is_hcl_expression(raw_type)
            else "gp2"
        )
        size_gb = _to_optional_float(flat_attrs.get("size"))
        if size_gb is None:
            return f"{vol_type} (size unset/variable)", "Config", 0.0, "unpriced"
        gb_display = int(size_gb) if size_gb.is_integer() else round(size_gb, 2)
        if vol_type in snap_ebs and snap_ebs[vol_type] is not None:
            rate = float(snap_ebs[vol_type])
            return f"{vol_type} ({gb_display} GB)", "Config", round(max(0.0, size_gb) * rate, 2), "snapshot"
        if vol_type in STORAGE_GB_MONTHLY_COSTS:
            rate = STORAGE_GB_MONTHLY_COSTS[vol_type]
            return (
                f"{vol_type} ({gb_display} GB)",
                "Config",
                round(max(0.0, size_gb) * rate * region_multiplier, 2),
                "baseline",
            )
        return f"{vol_type} ({gb_display} GB)", "Config", 0.0, "unpriced"

    if rtype == "aws_security_group":
        ingress_count = int(flat_attrs.get("_ingress_rule_count", 0) or 0)
        return f"{ingress_count} ingress rule(s)", "Config", 0.0, "unpriced"

    for key in ("instance_type", "instance_class", "machine_type", "vm_size", "node_type"):
        raw_sku = _unwrap_scalar(flat_attrs.get(key))
        if isinstance(raw_sku, str) and raw_sku.strip() and not _is_hcl_expression(raw_sku):
            sku = raw_sku.strip()
            sku_key = sku.lower()
            if sku_key in snap_ec2 and snap_ec2[sku_key] is not None:
                return sku, "SKU", round(float(snap_ec2[sku_key]), 2), "snapshot"
            if sku_key in snap_rds and snap_rds[sku_key] is not None:
                return sku, "SKU", round(float(snap_rds[sku_key]), 2), "snapshot"
            if sku_key in SKU_MONTHLY_COSTS:
                return sku, "SKU", round(SKU_MONTHLY_COSTS[sku_key] * region_multiplier, 2), "baseline"
            return sku, "SKU", 0.0, "unpriced"

    if rtype == "aws_nat_gateway":
        if snap_nat_hr is not None:
            return "nat-gateway", "SKU", round(float(snap_nat_hr) * HOURS_PER_MONTH, 2), "snapshot"
        return "nat-gateway", "SKU", round(NAT_GATEWAY_MONTHLY_USD * region_multiplier, 2), "baseline"

    if rtype in RESOURCE_TYPE_MONTHLY_COSTS:
        sku, cost = RESOURCE_TYPE_MONTHLY_COSTS[rtype]
        origin = "baseline" if cost > 0 else "unpriced"
        return sku, "SKU", round(cost * region_multiplier, 2), origin

    vol_type_raw = _unwrap_scalar(flat_attrs.get("volume_type") or flat_attrs.get("type"))
    if isinstance(vol_type_raw, str) and vol_type_raw.lower() in STORAGE_GB_MONTHLY_COSTS:
        sku = vol_type_raw.lower()
        gb = _to_optional_float(flat_attrs.get("size") or flat_attrs.get("allocated_storage"))
        if gb is None:
            return f"{sku} (size unset/variable)", "Config", 0.0, "unpriced"
        gb_display = int(gb) if gb.is_integer() else round(gb, 2)
        if sku in snap_ebs and snap_ebs[sku] is not None:
            return f"{sku} ({gb_display} GB)", "Config", round(max(0.0, gb) * float(snap_ebs[sku]), 2), "snapshot"
        return (
            f"{sku} ({gb_display} GB)",
            "Config",
            round(max(0.0, gb) * STORAGE_GB_MONTHLY_COSTS[sku] * region_multiplier, 2),
            "baseline",
        )

    if rtype == "aws_s3_bucket":
        acl = _unwrap_scalar(flat_attrs.get("acl"))
        return (str(acl) if acl else "s3-standard"), "Config", 0.0, "unpriced"

    return "standard", "Config", 0.0, "unpriced"


def _summarize_pricing_provenance(
    origins: list[str],
    active_region: str,
    region_multiplier: float,
    snapshot: Optional[dict[str, Any]],
) -> tuple[str, Optional[str], str]:
    snapshot_as_of = snapshot.get("generated_at") if isinstance(snapshot, dict) else None
    has_region_in_snapshot = (
        isinstance(snapshot, dict)
        and isinstance(snapshot.get("regions"), dict)
        and active_region in snapshot["regions"]
    )
    active_origins = {o for o in origins if o != "unpriced"}

    if "mixed" in active_origins or ("snapshot" in active_origins and "baseline" in active_origins):
        source = "mixed-snapshot-and-baseline"
        as_of = snapshot_as_of
        basis = (
            f"Mixed AWS Price List snapshot (as of {as_of}) + illustrative baseline "
            f"({active_region} x{region_multiplier:.2f})"
        )
    elif active_origins == {"snapshot"}:
        source = "aws-price-list-snapshot"
        as_of = snapshot_as_of
        basis = f"AWS Price List bulk snapshot (as of {as_of}) for {active_region}"
    elif active_origins == {"baseline"} or not has_region_in_snapshot:
        source = "illustrative-baseline"
        as_of = None
        basis = (
            f"Illustrative baseline multipliers relative to us-east-1 "
            f"(active: {active_region} x{region_multiplier:.2f}; not live AWS Price List API quotes)"
        )
    else:
        # Unpriced resources only, inside a snapshot-covered region
        source = "aws-price-list-snapshot"
        as_of = snapshot_as_of
        basis = f"AWS Price List bulk snapshot (as of {as_of}) for {active_region}"
    return source, as_of, basis


def parse_terraform_hcl(prompt: str, default_region: Optional[str] = None) -> dict[str, Any]:
    """Parse Terraform HCL blocks when present and extract resources, tags, regions, SKUs, and risks."""
    cleaned_prompt = prompt.lstrip("\ufeff") if prompt else ""
    if not cleaned_prompt.strip():
        return {}
    try:
        ast = hcl2.loads(cleaned_prompt)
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
                if pname == "aws":
                    bodies = pbody if isinstance(pbody, list) else [pbody]
                    for body in bodies:
                        if not isinstance(body, dict):
                            continue
                        raw_region = _unwrap_scalar(body.get("region"))
                        if isinstance(raw_region, str) and raw_region.strip() and not _is_hcl_expression(raw_region):
                            regions.append(raw_region.strip())

    deduped_regions = _dedupe(regions)
    active_region_source = deduped_regions[0] if deduped_regions else default_region
    active_region, region_multiplier = get_region_multiplier(active_region_source)
    snapshot = get_pricing_snapshot()
    snapshot_region = (
        snapshot.get("regions", {}).get(active_region)
        if isinstance(snapshot, dict)
        else None
    )

    resources: list[dict[str, Any]] = []
    parsed_resources: list[dict[str, Any]] = []
    resource_types: list[str] = []
    instance_types: list[str] = []
    storage_types: list[str] = []
    risky_attributes: list[str] = []
    structured_flags: list[dict[str, str]] = []
    price_origins: list[str] = []

    raw_resources = ast.get("resource", [])
    if isinstance(raw_resources, list):
        for block in raw_resources:
            if not isinstance(block, dict):
                continue
            for raw_rtype, instances in block.items():
                rtype = str(_unquote(raw_rtype))
                instance_dicts = instances if isinstance(instances, list) else [instances]
                for inst_map in instance_dicts:
                    if not isinstance(inst_map, dict):
                        continue
                    for raw_rname, body in inst_map.items():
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
                            is_security_group=(rtype == "aws_security_group"),
                        )
                        deduped_tags = _dedupe(resource_tags)
                        sku, label, monthly_cost, price_origin = _resolve_resource_pricing(
                            rtype,
                            flat_attrs,
                            region_multiplier=region_multiplier,
                            snapshot_region=snapshot_region,
                        )
                        price_origins.append(price_origin)
                        resource_types.append(rtype)
                        resources.append({
                            "type": rtype,
                            "name": rname,
                            "attributes": flat_attrs,
                            "tags": deduped_tags,
                            "region": active_region,
                        })
                        parsed_resources.append({
                            "type": rtype,
                            "name": rname,
                            "sku": sku,
                            "label": label,
                            "monthly_cost": monthly_cost,
                            "tags": deduped_tags,
                            "region": active_region,
                            "region_multiplier": region_multiplier,
                            "pricing_source": price_origin,
                        })

    if not resources and not deduped_regions:
        return {}

    pricing_source, pricing_as_of, pricing_basis = _summarize_pricing_provenance(
        price_origins,
        active_region,
        region_multiplier,
        snapshot,
    )

    return {
        "resources": resources,
        "parsed_resources": parsed_resources,
        "resource_types": _dedupe(resource_types),
        "instance_types": _dedupe(instance_types),
        "storage_types": _dedupe(storage_types),
        "regions": deduped_regions,
        "active_region": active_region,
        "region_multiplier": region_multiplier,
        "pricing_source": pricing_source,
        "pricing_as_of": pricing_as_of,
        "pricing_basis": pricing_basis,
        "price_origins": price_origins,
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
    parsed_hcl = parse_terraform_hcl(prompt) if hcl_data is None else hcl_data
    suppressed_regex_rules: set[str] = set()
    for flag in parsed_hcl.get("structured_flags", []):
        suppressed_regex_rules.update(_AST_SUPERSEDES_REGEX.get(flag["rule"], set()))
    if any(r.get("type") == "aws_security_group" for r in parsed_hcl.get("resources", [])):
        suppressed_regex_rules.update({"Open Ingress CIDR", "Exposed SSH/RDP Port"})

    findings = [
        message
        for _, rule, pattern, message in SECURITY_RULES
        if rule not in suppressed_regex_rules and pattern.search(prompt)
    ]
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

    active_region = parsed_hcl.get("active_region")
    region_multiplier = float(parsed_hcl.get("region_multiplier", 1.0) or 1.0)
    if active_region and region_multiplier != 1.0:
        anchors.append(
            f"Illustrative regional pricing factor applied relative to us-east-1: "
            f"{active_region} (×{region_multiplier:.2f}; static reference multiplier, not a live AWS Price List quote)."
        )

    if parsed_hcl.get("resources"):
        parts = []
        for res in parsed_hcl["resources"]:
            attrs = res.get("attributes", {})
            sku = attrs.get("instance_type") or attrs.get("instance_class")
            parts.append(f"{res['type']}.{res['name']}" + (f" ({sku})" if sku else ""))
        anchors.append(f"Parsed Terraform HCL resources: {', '.join(parts)}.")
    return _dedupe(anchors)


def build_static_audit(
    prompt: str,
    hcl_data: dict[str, Any] | None = None,
    budget_limit: float | None = None,
    initial_cost: float = 0.0,
    default_region: Optional[str] = None,
) -> dict[str, Any]:
    """Build deterministic resource, security flag, baseline cost, and budget status payload."""
    parsed_hcl = parse_terraform_hcl(prompt, default_region=default_region) if hcl_data is None else hcl_data
    parsed_resources = list(parsed_hcl.get("parsed_resources", []))

    active_region, region_multiplier = get_region_multiplier(
        parsed_hcl.get("active_region") or default_region
    )

    flags: list[dict[str, str]] = []
    seen_rules: set[str] = set()
    for flag in parsed_hcl.get("structured_flags", []):
        rule_key = f"{flag['rule']}:{flag['detail']}"
        if rule_key not in seen_rules:
            seen_rules.add(rule_key)
            flags.append(flag)

    suppressed_regex_rules: set[str] = set()
    for flag in flags:
        suppressed_regex_rules.update(_AST_SUPERSEDES_REGEX.get(flag["rule"], set()))
    if any(r.get("type") == "aws_security_group" for r in parsed_hcl.get("resources", [])):
        suppressed_regex_rules.update({"Open Ingress CIDR", "Exposed SSH/RDP Port"})

    for severity, rule, pattern, detail in SECURITY_RULES:
        if rule not in suppressed_regex_rules and pattern.search(prompt):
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
        origins = [str(item.get("pricing_source", "unpriced")) for item in parsed_resources]
        snapshot = get_pricing_snapshot()
        pricing_source, pricing_as_of, pricing_basis = _summarize_pricing_provenance(
            origins,
            active_region,
            region_multiplier,
            snapshot,
        )
    else:
        baseline_cost = round(
            sum(cost for _, cost, pattern, _ in PRICING_ANCHORS if cost > 0 and pattern.search(prompt))
            * region_multiplier,
            2,
        )
        snapshot = get_pricing_snapshot()
        if parsed_hcl:
            pricing_source = parsed_hcl.get("pricing_source", "illustrative-baseline")
            pricing_as_of = parsed_hcl.get("pricing_as_of")
            pricing_basis = parsed_hcl.get(
                "pricing_basis",
                f"Illustrative baseline multipliers relative to us-east-1 (active: {active_region} x{region_multiplier:.2f}; not live AWS Price List API quotes)",
            )
        else:
            pricing_source = "illustrative-baseline"
            pricing_as_of = None
            pricing_basis = (
                f"Illustrative baseline multipliers relative to us-east-1 "
                f"(active: {active_region} x{region_multiplier:.2f}; not live AWS Price List API quotes)"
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
        "region": active_region,
        "region_multiplier": region_multiplier,
        "pricing_source": pricing_source,
        "pricing_as_of": pricing_as_of,
        "pricing_basis": pricing_basis,
    }
