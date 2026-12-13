import re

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
        re.compile(r"\b(?:eks|gke|aks)\b", re.IGNORECASE),
        "Managed Kubernetes control plane: AWS EKS $73.00/mo ($0.10/hr); GCP GKE $73.00/mo (1 zonal cluster free on Standard); Azure AKS $0.00/mo Free tier or $73.00/mo Uptime SLA Standard.",
    ),
)


def scan_security_rules(prompt: str) -> list[str]:
    """Run deterministic regex checks for common cloud security misconfigurations."""
    if not prompt:
        return []
    return [message for pattern, message in SECURITY_RULES if pattern.search(prompt)]


def anchor_cloud_pricing(prompt: str) -> list[str]:
    """Return reference monthly USD pricing anchors for recognized SKUs and resources."""
    if not prompt:
        return []
    return [anchor for pattern, anchor in PRICING_ANCHORS if pattern.search(prompt)]
