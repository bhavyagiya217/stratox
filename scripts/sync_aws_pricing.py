import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, BinaryIO, Callable, Optional
import urllib.request

import ijson

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from api.engine import (
        HOURS_PER_MONTH,
        NAT_GATEWAY_HOURLY_USD,
        REGION_PRICE_MULTIPLIERS,
        SKU_MONTHLY_COSTS,
        STORAGE_GB_MONTHLY_COSTS,
    )
except ImportError:
    from engine import (
        HOURS_PER_MONTH,
        NAT_GATEWAY_HOURLY_USD,
        REGION_PRICE_MULTIPLIERS,
        SKU_MONTHLY_COSTS,
        STORAGE_GB_MONTHLY_COSTS,
    )

AWS_PRICING_HOST = "https://pricing.us-east-1.amazonaws.com"
DEFAULT_REGIONS: tuple[str, ...] = (
    "us-east-1",
    "us-east-2",
    "us-west-2",
    "ap-south-1",
    "eu-west-1",
    "eu-west-3",
)
TARGET_EC2_TYPES: tuple[str, ...] = (
    "t3.medium",
    "m5.large",
    "m5.2xlarge",
    "m5.24xlarge",
)
TARGET_RDS_TYPES: tuple[str, ...] = (
    "db.t3.micro",
    "db.t3.medium",
    "db.r5.large",
    "db.r5.12xlarge",
)
TARGET_EBS_TYPES: tuple[str, ...] = ("gp2", "gp3")

# Illustrative EC2 baseline fallback for m5.24xlarge if missing from snapshot/baseline table
FALLBACK_EC2_BASELINES: dict[str, float] = {
    "t3.medium": SKU_MONTHLY_COSTS.get("t3.medium", 30.37),
    "m5.large": SKU_MONTHLY_COSTS.get("m5.large", 70.08),
    "m5.2xlarge": SKU_MONTHLY_COSTS.get("m5.2xlarge", 280.32),
    "m5.24xlarge": round(4.608 * HOURS_PER_MONTH, 2),
}
FALLBACK_RDS_BASELINES: dict[str, float] = {
    "db.t3.micro": SKU_MONTHLY_COSTS.get("db.t3.micro", 12.41),
    "db.t3.medium": SKU_MONTHLY_COSTS.get("db.t3.medium", 49.64),
    "db.r5.large": SKU_MONTHLY_COSTS.get("db.r5.large", 182.50),
    "db.r5.12xlarge": SKU_MONTHLY_COSTS.get("db.r5.12xlarge", 4380.00),
}


def _default_region_payload(region: str) -> dict[str, Any]:
    mult = REGION_PRICE_MULTIPLIERS.get(region, 1.0)
    return {
        "ec2": {sku: round(rate * mult, 2) for sku, rate in sorted(FALLBACK_EC2_BASELINES.items())},
        "rds": {sku: round(rate * mult, 2) for sku, rate in sorted(FALLBACK_RDS_BASELINES.items())},
        "ebs_per_gb": {
            vol: round(rate * mult, 4) for vol, rate in sorted(STORAGE_GB_MONTHLY_COSTS.items())
        },
        "nat_gateway_hourly": round(NAT_GATEWAY_HOURLY_USD * mult, 4),
    }


def _ec2_product_matcher(product_family: str, attrs: dict[str, Any]) -> Optional[str]:
    if product_family == "Compute Instance":
        instance_type = str(attrs.get("instanceType", ""))
        if (
            instance_type in TARGET_EC2_TYPES
            and attrs.get("operatingSystem") == "Linux"
            and attrs.get("tenancy") == "Shared"
            and attrs.get("preInstalledSw") == "NA"
            and attrs.get("capacitystatus") == "Used"
            and attrs.get("operation", "") == "RunInstances"
            and attrs.get("marketoption", "OnDemand") == "OnDemand"
        ):
            return f"ec2:{instance_type}"
    elif product_family == "Storage":
        vol = str(attrs.get("volumeApiName", ""))
        usagetype = str(attrs.get("usagetype", ""))
        az_cfg = str(attrs.get("ebsAzConfiguration", "single-az")).lower()
        if vol in TARGET_EBS_TYPES and usagetype.endswith(f"EBS:VolumeUsage.{vol}") and az_cfg in {"single-az", ""}:
            return f"ebs:{vol}"
    elif product_family == "NAT Gateway":
        usagetype = str(attrs.get("usagetype", ""))
        if usagetype.endswith("NatGateway-Hours") and "RegionalNatGateway" not in usagetype:
            operation = str(attrs.get("operation", ""))
            if operation in {"NatGateway", ""}:
                return "nat_gateway"
    return None


def _build_rds_matcher(rds_engine: str) -> Callable[[str, dict[str, Any]], Optional[str]]:
    def _rds_product_matcher(product_family: str, attrs: dict[str, Any]) -> Optional[str]:
        if product_family != "Database Instance":
            return None
        instance_type = str(attrs.get("instanceType", ""))
        usagetype = str(attrs.get("usagetype", ""))
        if (
            instance_type in TARGET_RDS_TYPES
            and attrs.get("databaseEngine") == rds_engine
            and attrs.get("deploymentOption") == "Single-AZ"
            and attrs.get("licenseModel") == "No license required"
            and "UnusedBox:" not in usagetype
            and "InstanceUsage:" in usagetype
        ):
            return f"rds:{instance_type}"
        return None

    return _rds_product_matcher


def _extract_prices_from_stream(
    stream: BinaryIO,
    matcher: Callable[[str, dict[str, Any]], Optional[str]],
    *,
    expected_tags: Optional[int] = None,
) -> dict[str, float]:
    """Stream-parse an AWS Price List bulk offer JSON without loading it into memory."""
    sku_to_tag: dict[str, str] = {}
    matched_tags: set[str] = set()
    prices: dict[str, float] = {}

    cur_prod_sku: Optional[str] = None
    cur_fam = ""
    cur_attrs: dict[str, Any] = {}
    in_attrs = False

    cur_term_sku: Optional[str] = None
    cur_usd: Optional[float] = None
    saw_terms_before_products = False

    for prefix, event, value in ijson.parse(stream):
        if prefix == "terms.OnDemand" and event == "start_map" and not sku_to_tag:
            saw_terms_before_products = True

        if prefix == "products" and event == "map_key":
            cur_prod_sku = str(value)
            cur_fam = ""
            cur_attrs = {}
            in_attrs = False
        elif cur_prod_sku is not None:
            if prefix == f"products.{cur_prod_sku}.productFamily" and event == "string":
                cur_fam = str(value)
            elif prefix == f"products.{cur_prod_sku}.attributes" and event == "start_map":
                in_attrs = True
            elif prefix == f"products.{cur_prod_sku}.attributes" and event == "end_map":
                in_attrs = False
            elif in_attrs and event in {"string", "number", "boolean"}:
                cur_attrs[prefix.rsplit(".", 1)[-1]] = value
            elif prefix == f"products.{cur_prod_sku}" and event == "end_map":
                tag = matcher(cur_fam, cur_attrs)
                if tag and tag not in matched_tags:
                    sku_to_tag[cur_prod_sku] = tag
                    matched_tags.add(tag)
                cur_prod_sku = None
        elif prefix == "terms.OnDemand" and event == "map_key":
            sku_key = str(value)
            cur_term_sku = sku_key if sku_key in sku_to_tag else None
            cur_usd = None
        elif cur_term_sku is not None:
            if prefix.endswith(".pricePerUnit.USD") and event in {"string", "number"}:
                try:
                    cur_usd = float(value)
                except (TypeError, ValueError):
                    cur_usd = None
            elif prefix == f"terms.OnDemand.{cur_term_sku}" and event == "end_map":
                tag = sku_to_tag[cur_term_sku]
                if cur_usd is not None and cur_usd >= 0.0:
                    prices[tag] = cur_usd
                cur_term_sku = None
                cur_usd = None
                if expected_tags is not None and len(prices) >= expected_tags:
                    break

    if saw_terms_before_products and sku_to_tag and len(prices) < len(sku_to_tag) and stream.seekable():
        stream.seek(0)
        cur_term_sku = None
        cur_usd = None
        for prefix, event, value in ijson.parse(stream):
            if prefix == "terms.OnDemand" and event == "map_key":
                sku_key = str(value)
                cur_term_sku = sku_key if sku_key in sku_to_tag else None
                cur_usd = None
            elif cur_term_sku is not None:
                if prefix.endswith(".pricePerUnit.USD") and event in {"string", "number"}:
                    try:
                        cur_usd = float(value)
                    except (TypeError, ValueError):
                        cur_usd = None
                elif prefix == f"terms.OnDemand.{cur_term_sku}" and event == "end_map":
                    tag = sku_to_tag[cur_term_sku]
                    if cur_usd is not None and cur_usd >= 0.0:
                        prices[tag] = cur_usd
                    cur_term_sku = None
                    cur_usd = None
                    if expected_tags is not None and len(prices) >= expected_tags:
                        break

    return prices


def _fetch_region_index(service_code: str, timeout: int = 30) -> dict[str, str]:
    url = f"{AWS_PRICING_HOST}/offers/v1.0/aws/{service_code}/current/region_index.json"
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    raw_regions = payload.get("regions", {})
    urls: dict[str, str] = {}
    for region, info in raw_regions.items():
        if isinstance(info, dict) and isinstance(info.get("currentVersionUrl"), str):
            urls[region] = AWS_PRICING_HOST + info["currentVersionUrl"]
    return urls


def _find_fixture_file(input_dir: Path, service_code: str, region: str) -> Optional[Path]:
    candidates = [
        input_dir / service_code / f"{region}.json",
        input_dir / service_code / region / "index.json",
        input_dir / f"{service_code}_{region}.json",
        input_dir / f"{service_code.lower()}_{region}.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _sync_single_region(
    region: str,
    *,
    existing_region: Optional[dict[str, Any]],
    ec2_url: Optional[str],
    rds_url: Optional[str],
    input_dir: Optional[Path],
    rds_engine: str,
    timeout: int,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    defaults = _default_region_payload(region)
    prior = deepcopy(existing_region) if isinstance(existing_region, dict) else {}

    region_out: dict[str, Any] = {
        "ec2": dict(prior.get("ec2") or defaults["ec2"]),
        "rds": dict(prior.get("rds") or defaults["rds"]),
        "ebs_per_gb": dict(prior.get("ebs_per_gb") or defaults["ebs_per_gb"]),
        "nat_gateway_hourly": prior.get("nat_gateway_hourly", defaults["nat_gateway_hourly"]),
    }
    sources: dict[str, Any] = {
        "ec2": {sku: ("existing-snapshot" if sku in (prior.get("ec2") or {}) else "illustrative-baseline") for sku in TARGET_EC2_TYPES},
        "rds": {sku: ("existing-snapshot" if sku in (prior.get("rds") or {}) else "illustrative-baseline") for sku in TARGET_RDS_TYPES},
        "ebs_per_gb": {vol: ("existing-snapshot" if vol in (prior.get("ebs_per_gb") or {}) else "illustrative-baseline") for vol in TARGET_EBS_TYPES},
        "nat_gateway_hourly": "existing-snapshot" if "nat_gateway_hourly" in prior else "illustrative-baseline",
    }
    warnings: list[str] = []

    # 1. EC2 / EBS / NAT Gateway offer stream
    ec2_prices: dict[str, float] = {}
    try:
        if input_dir is not None:
            fixture_path = _find_fixture_file(input_dir, "AmazonEC2", region)
            if fixture_path is not None:
                with fixture_path.open("rb") as fh:
                    ec2_prices = _extract_prices_from_stream(fh, _ec2_product_matcher, expected_tags=7)
            else:
                warnings.append(f"[{region}] Missing offline AmazonEC2 fixture; keeping existing/baseline EC2, EBS, and NAT values.")
        elif ec2_url:
            with urllib.request.urlopen(ec2_url, timeout=timeout) as resp:
                ec2_prices = _extract_prices_from_stream(resp, _ec2_product_matcher, expected_tags=7)
        else:
            warnings.append(f"[{region}] Region not found in AWS AmazonEC2 index; keeping existing/baseline EC2, EBS, and NAT values.")
    except Exception as exc:
        warnings.append(f"[{region}] Failed to fetch/parse AmazonEC2 offer ({exc}); keeping existing/baseline values.")

    for sku in TARGET_EC2_TYPES:
        key = f"ec2:{sku}"
        if key in ec2_prices:
            region_out["ec2"][sku] = round(ec2_prices[key] * HOURS_PER_MONTH, 2)
            sources["ec2"][sku] = "aws-price-list-bulk"
        elif ec2_prices:
            warnings.append(f"[{region}] EC2 SKU {sku} not matched in offer; keeping {sources['ec2'][sku]} value.")

    for vol in TARGET_EBS_TYPES:
        key = f"ebs:{vol}"
        if key in ec2_prices:
            region_out["ebs_per_gb"][vol] = round(ec2_prices[key], 4)
            sources["ebs_per_gb"][vol] = "aws-price-list-bulk"
        elif ec2_prices:
            warnings.append(f"[{region}] EBS type {vol} not matched in offer; keeping {sources['ebs_per_gb'][vol]} value.")

    if "nat_gateway" in ec2_prices:
        region_out["nat_gateway_hourly"] = round(ec2_prices["nat_gateway"], 4)
        sources["nat_gateway_hourly"] = "aws-price-list-bulk"
    elif ec2_prices:
        warnings.append(f"[{region}] NAT Gateway hourly rate not matched in offer; keeping {sources['nat_gateway_hourly']} value.")

    # 2. RDS offer stream
    rds_prices: dict[str, float] = {}
    rds_matcher = _build_rds_matcher(rds_engine)
    try:
        if input_dir is not None:
            fixture_path = _find_fixture_file(input_dir, "AmazonRDS", region)
            if fixture_path is not None:
                with fixture_path.open("rb") as fh:
                    rds_prices = _extract_prices_from_stream(fh, rds_matcher, expected_tags=len(TARGET_RDS_TYPES))
            else:
                warnings.append(f"[{region}] Missing offline AmazonRDS fixture; keeping existing/baseline RDS values.")
        elif rds_url:
            with urllib.request.urlopen(rds_url, timeout=timeout) as resp:
                rds_prices = _extract_prices_from_stream(resp, rds_matcher, expected_tags=len(TARGET_RDS_TYPES))
        else:
            warnings.append(f"[{region}] Region not found in AWS AmazonRDS index; keeping existing/baseline RDS values.")
    except Exception as exc:
        warnings.append(f"[{region}] Failed to fetch/parse AmazonRDS offer ({exc}); keeping existing/baseline RDS values.")

    for sku in TARGET_RDS_TYPES:
        key = f"rds:{sku}"
        if key in rds_prices:
            region_out["rds"][sku] = round(rds_prices[key] * HOURS_PER_MONTH, 2)
            sources["rds"][sku] = "aws-price-list-bulk"
        elif rds_prices:
            warnings.append(f"[{region}] RDS SKU {sku} not matched in offer; keeping {sources['rds'][sku]} value.")

    # Deterministic sorted keys inside each region object
    region_out["ec2"] = dict(sorted(region_out["ec2"].items()))
    region_out["rds"] = dict(sorted(region_out["rds"].items()))
    region_out["ebs_per_gb"] = dict(sorted(region_out["ebs_per_gb"].items()))
    region_out["sources"] = sources
    return region_out, sources, warnings


def sync_aws_pricing(
    *,
    output_path: str | Path = "data/aws_pricing_snapshot.json",
    input_dir: Optional[str | Path] = None,
    regions: tuple[str, ...] = DEFAULT_REGIONS,
    rds_engine: str = "MySQL",
    timeout: int = 120,
    max_workers: int = 3,
) -> tuple[dict[str, Any], list[str]]:
    """Sync regional AWS On-Demand pricing into a deterministic snapshot JSON file."""
    out_file = Path(output_path)
    existing_snapshot: dict[str, Any] = {}
    if out_file.is_file():
        try:
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("regions"), dict):
                existing_snapshot = loaded
        except Exception:
            existing_snapshot = {}

    existing_regions = dict(existing_snapshot.get("regions", {}))
    fixture_dir = Path(input_dir) if input_dir is not None else None
    all_warnings: list[str] = []

    ec2_urls: dict[str, str] = {}
    rds_urls: dict[str, str] = {}
    if fixture_dir is None:
        try:
            ec2_urls = _fetch_region_index("AmazonEC2", timeout=min(30, timeout))
        except Exception as exc:
            all_warnings.append(f"Failed to fetch AmazonEC2 region_index.json ({exc}); preserving existing/baseline EC2/EBS/NAT values.")
        try:
            rds_urls = _fetch_region_index("AmazonRDS", timeout=min(30, timeout))
        except Exception as exc:
            all_warnings.append(f"Failed to fetch AmazonRDS region_index.json ({exc}); preserving existing/baseline RDS values.")

    synced_regions: dict[str, Any] = {}
    # Preserve any previously cached regions outside current --regions selection
    for prev_region, prev_data in existing_regions.items():
        if prev_region not in regions and isinstance(prev_data, dict):
            synced_regions[prev_region] = prev_data

    workers = max(1, min(max_workers, len(regions)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(
                _sync_single_region,
                region,
                existing_region=existing_regions.get(region),
                ec2_url=ec2_urls.get(region) or (f"{AWS_PRICING_HOST}/offers/v1.0/aws/AmazonEC2/current/{region}/index.json" if ec2_urls else None),
                rds_url=rds_urls.get(region) or (f"{AWS_PRICING_HOST}/offers/v1.0/aws/AmazonRDS/current/{region}/index.json" if rds_urls else None),
                input_dir=fixture_dir,
                rds_engine=rds_engine,
                timeout=timeout,
            ): region
            for region in regions
        }
        for future in as_completed(future_map):
            region = future_map[future]
            region_data, _, warns = future.result()
            synced_regions[region] = region_data
            all_warnings.extend(warns)

    snapshot: dict[str, Any] = {
        "schema_version": 1,
        "source": "aws-price-list-bulk",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "currency": "USD",
        "hours_per_month": HOURS_PER_MONTH,
        "regions": {reg: synced_regions[reg] for reg in sorted(synced_regions)},
    }

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return snapshot, sorted(all_warnings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync published AWS On-Demand pricing via incremental Price List JSON streaming."
    )
    parser.add_argument(
        "--output",
        default="data/aws_pricing_snapshot.json",
        help="Path to write the deterministic pricing snapshot JSON (default: data/aws_pricing_snapshot.json).",
    )
    parser.add_argument(
        "--input-dir",
        default=None,
        help="Optional local fixture directory containing offline AWS offer files (no network calls).",
    )
    parser.add_argument(
        "--regions",
        nargs="+",
        default=list(DEFAULT_REGIONS),
        help="AWS regions to sync (default: us-east-1 us-east-2 us-west-2 ap-south-1 eu-west-1 eu-west-3).",
    )
    parser.add_argument(
        "--rds-engine",
        default="MySQL",
        help="Consistent RDS Single-AZ engine baseline to sync (default: MySQL).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="HTTP read timeout in seconds per regional offer stream (default: 120).",
    )
    args = parser.parse_args(argv)

    snapshot, warnings = sync_aws_pricing(
        output_path=args.output,
        input_dir=args.input_dir,
        regions=tuple(args.regions),
        rds_engine=args.rds_engine,
        timeout=args.timeout,
    )

    for warn in warnings:
        print(f"WARNING: {warn}", file=sys.stderr)

    print(
        f"Synced AWS pricing snapshot ({len(snapshot['regions'])} region(s), "
        f"generated_at={snapshot['generated_at']}) -> {args.output}"
    )
    for region, payload in snapshot["regions"].items():
        sources = payload.get("sources", {})
        ec2_live = sum(1 for v in (sources.get("ec2") or {}).values() if v == "aws-price-list-bulk")
        rds_live = sum(1 for v in (sources.get("rds") or {}).values() if v == "aws-price-list-bulk")
        ebs_live = sum(1 for v in (sources.get("ebs_per_gb") or {}).values() if v == "aws-price-list-bulk")
        nat_src = sources.get("nat_gateway_hourly", "unknown")
        print(
            f"  {region}: ec2={ec2_live}/{len(TARGET_EC2_TYPES)} live, "
            f"rds={rds_live}/{len(TARGET_RDS_TYPES)} live, "
            f"ebs={ebs_live}/{len(TARGET_EBS_TYPES)} live, nat_gw={nat_src}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
