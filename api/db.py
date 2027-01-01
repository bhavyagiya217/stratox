from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import uuid

logger = logging.getLogger("stratox.db")

_AKIA_PATTERN = re.compile(r"AKIA[0-9A-Z]{16}")
_DEFAULT_SQLITE_PATH = Path(__file__).resolve().parent / "data" / "stratox.db"
_INITIALIZED_TARGETS: set[tuple[str, str]] = set()


def redact_secrets(text: str) -> str:
    """Redact potential hardcoded AWS access key IDs before persistence."""
    return _AKIA_PATTERN.sub("[REDACTED_AWS_KEY]", text or "")


def _normalize_postgres_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    parsed = urlsplit(url)
    query_items = dict(parse_qsl(parsed.query, keep_blank_values=True))
    host = (parsed.hostname or "").lower()
    if "sslmode" not in query_items and host not in {"localhost", "127.0.0.1", "::1"}:
        query_items["sslmode"] = "require"
        return urlunsplit(parsed._replace(query=urlencode(query_items)))
    return url


def _get_backend_config() -> tuple[str, str]:
    db_url = os.getenv("DATABASE_URL", "").strip()
    if db_url:
        return "postgres", _normalize_postgres_url(db_url)
    sqlite_override = os.getenv("STRATOX_SQLITE_PATH", "").strip()
    sqlite_path = Path(sqlite_override) if sqlite_override else _DEFAULT_SQLITE_PATH
    return "sqlite", str(sqlite_path.resolve())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _adapt_sql(sql: str, backend: str) -> str:
    return sql.replace("?", "%s") if backend == "postgres" else sql


def _ensure_schema(conn: Any, backend: str, target_key: str) -> None:
    cache_key = (backend, target_key)
    if cache_key in _INITIALIZED_TARGETS:
        if backend == "postgres" or Path(target_key).exists():
            return

    ddl_statements = (
        """
        CREATE TABLE IF NOT EXISTS scan_runs (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            workspace_id TEXT NOT NULL DEFAULT 'default',
            analysis_mode TEXT NOT NULL,
            prompt_preview TEXT NOT NULL,
            initial_cost DOUBLE PRECISION NOT NULL,
            optimized_cost DOUBLE PRECISION NOT NULL,
            savings DOUBLE PRECISION NOT NULL,
            baseline_cost DOUBLE PRECISION NOT NULL,
            budget_limit DOUBLE PRECISION,
            budget_status TEXT NOT NULL,
            region TEXT NOT NULL,
            pricing_source TEXT NOT NULL,
            model_used TEXT NOT NULL,
            status TEXT NOT NULL,
            latency_ms INTEGER NOT NULL,
            deterministic_hits INTEGER NOT NULL,
            static_audit_json TEXT NOT NULL,
            analysis_output TEXT NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_scan_runs_workspace_created
        ON scan_runs (workspace_id, created_at DESC)
        """,
        """
        CREATE TABLE IF NOT EXISTS workspace_policies (
            workspace_id TEXT PRIMARY KEY,
            monthly_budget_usd DOUBLE PRECISION,
            updated_at TEXT NOT NULL
        )
        """,
    )
    with conn.cursor() if backend == "postgres" else _sqlite_cursor(conn) as cur:
        for stmt in ddl_statements:
            cur.execute(stmt)
    conn.commit()
    _INITIALIZED_TARGETS.add(cache_key)


@contextmanager
def _sqlite_cursor(conn: sqlite3.Connection) -> Iterator[sqlite3.Cursor]:
    cur = conn.cursor()
    try:
        yield cur
    finally:
        cur.close()


@contextmanager
def _open_connection(*, ensure_schema: bool = True) -> Iterator[tuple[Any, str]]:
    backend, target = _get_backend_config()
    if backend == "postgres":
        import psycopg

        conn = psycopg.connect(target, connect_timeout=5)
        try:
            if ensure_schema:
                _ensure_schema(conn, backend, target)
            yield conn, backend
        finally:
            conn.close()
    else:
        db_file = Path(target)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_file), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            if ensure_schema:
                _ensure_schema(conn, backend, target)
            yield conn, backend
        finally:
            conn.close()


def init_db() -> bool:
    """Idempotently initialize DB tables. Never raises on startup if DB is temporarily offline."""
    try:
        with _open_connection(ensure_schema=True):
            return True
    except Exception as exc:
        logger.warning("Database initialization skipped/failed (%s)", exc)
        return False


def get_db_status() -> dict[str, Any]:
    """Return active storage backend and connectivity without exposing secrets."""
    backend, _ = _get_backend_config()
    try:
        with _open_connection(ensure_schema=True) as (conn, active_backend):
            with conn.cursor() if active_backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"backend": active_backend, "connected": True}
    except Exception as exc:
        logger.warning("Database health check failed (%s)", exc)
        return {"backend": backend, "connected": False}


def save_scan(
    *,
    analysis_mode: str,
    prompt: str,
    initial_cost: float,
    optimized_cost: float,
    savings: float,
    baseline_cost: float,
    budget_limit: Optional[float],
    budget_status: str,
    region: str,
    pricing_source: str,
    model_used: str,
    status: str,
    latency_ms: int,
    deterministic_hits: int,
    static_audit: dict[str, Any],
    analysis_output: str,
    workspace_id: str = "default",
) -> Optional[str]:
    """Persist a completed scan run cleanly, returning scan UUID or None on transient failure."""
    scan_id = str(uuid.uuid4())
    created_at = _utc_now_iso()
    prompt_preview = redact_secrets(prompt.strip())[:500]
    safe_output = redact_secrets(analysis_output)
    audit_json = json.dumps(static_audit or {}, separators=(",", ":"))

    insert_sql = """
        INSERT INTO scan_runs (
            id, created_at, workspace_id, analysis_mode, prompt_preview,
            initial_cost, optimized_cost, savings, baseline_cost,
            budget_limit, budget_status, region, pricing_source,
            model_used, status, latency_ms, deterministic_hits,
            static_audit_json, analysis_output
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    params = (
        scan_id,
        created_at,
        workspace_id,
        analysis_mode,
        prompt_preview,
        round(float(initial_cost), 2),
        round(float(optimized_cost), 2),
        round(float(savings), 2),
        round(float(baseline_cost), 2),
        round(float(budget_limit), 2) if budget_limit is not None else None,
        budget_status,
        region,
        pricing_source,
        model_used,
        status,
        int(latency_ms),
        int(deterministic_hits),
        audit_json,
        safe_output,
    )
    try:
        with _open_connection(ensure_schema=True) as (conn, backend):
            with conn.cursor() if backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute(_adapt_sql(insert_sql, backend), params)
            conn.commit()
        return scan_id
    except Exception as exc:
        logger.warning("Failed to persist scan run (%s)", exc)
        return None


def list_scans(limit: int = 10, workspace_id: str = "default") -> dict[str, Any]:
    """Return latest scans and aggregate totals for the workspace."""
    backend, _ = _get_backend_config()
    safe_limit = max(1, min(int(limit), 50))
    agg_sql = "SELECT COALESCE(SUM(initial_cost), 0), COALESCE(SUM(savings), 0) FROM scan_runs WHERE workspace_id = ?"
    rows_sql = """
        SELECT
            id, created_at, workspace_id, analysis_mode, prompt_preview,
            initial_cost, optimized_cost, savings, baseline_cost,
            budget_limit, budget_status, region, pricing_source,
            model_used, status, latency_ms, deterministic_hits,
            static_audit_json, analysis_output
        FROM scan_runs
        WHERE workspace_id = ?
        ORDER BY created_at DESC
        LIMIT ?
    """
    try:
        with _open_connection(ensure_schema=True) as (conn, active_backend):
            with conn.cursor() if active_backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute(_adapt_sql(agg_sql, active_backend), (workspace_id,))
                agg_row = cur.fetchone()
                total_spend = round(float(agg_row[0] or 0.0), 2) if agg_row else 0.0
                total_savings = round(float(agg_row[1] or 0.0), 2) if agg_row else 0.0

                cur.execute(_adapt_sql(rows_sql, active_backend), (workspace_id, safe_limit))
                raw_rows = cur.fetchall()

        scans: list[dict[str, Any]] = []
        for row in raw_rows:
            vals = tuple(row)
            try:
                parsed_audit = json.loads(vals[17]) if vals[17] else {}
            except Exception:
                parsed_audit = {}
            scans.append({
                "id": vals[0],
                "created_at": vals[1],
                "workspace_id": vals[2],
                "analysis_mode": vals[3],
                "prompt_preview": vals[4],
                "initial_cost": round(float(vals[5] or 0.0), 2),
                "optimized_cost": round(float(vals[6] or 0.0), 2),
                "savings": round(float(vals[7] or 0.0), 2),
                "baseline_cost": round(float(vals[8] or 0.0), 2),
                "budget_limit": round(float(vals[9]), 2) if vals[9] is not None else None,
                "budget_status": vals[10],
                "region": vals[11],
                "pricing_source": vals[12],
                "model_used": vals[13],
                "routing_node": vals[13],
                "status": vals[14],
                "latency_ms": int(vals[15] or 0),
                "deterministic_hits": int(vals[16] or 0),
                "static_audit": parsed_audit,
                "analysis_output": vals[18],
            })
        return {
            "scans": scans,
            "total_spend": total_spend,
            "total_savings": total_savings,
            "backend": active_backend,
        }
    except Exception as exc:
        logger.warning("Failed to list scans (%s)", exc)
        return {
            "scans": [],
            "total_spend": 0.0,
            "total_savings": 0.0,
            "backend": backend,
        }


def clear_scans(workspace_id: str = "default") -> dict[str, Any]:
    """Delete persisted scan runs for the workspace."""
    backend, _ = _get_backend_config()
    delete_sql = "DELETE FROM scan_runs WHERE workspace_id = ?"
    try:
        with _open_connection(ensure_schema=True) as (conn, active_backend):
            with conn.cursor() if active_backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute(_adapt_sql(delete_sql, active_backend), (workspace_id,))
                deleted = max(0, int(cur.rowcount or 0))
            conn.commit()
        return {"cleared": True, "deleted_count": deleted, "backend": active_backend}
    except Exception as exc:
        logger.warning("Failed to clear scans (%s)", exc)
        return {"cleared": False, "deleted_count": 0, "backend": backend}


def get_workspace_policy(workspace_id: str = "default") -> dict[str, Any]:
    """Read stored default monthly budget cap for the workspace."""
    backend, _ = _get_backend_config()
    select_sql = "SELECT monthly_budget_usd, updated_at FROM workspace_policies WHERE workspace_id = ?"
    try:
        with _open_connection(ensure_schema=True) as (conn, active_backend):
            with conn.cursor() if active_backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute(_adapt_sql(select_sql, active_backend), (workspace_id,))
                row = cur.fetchone()
        if not row:
            return {
                "workspace_id": workspace_id,
                "monthly_budget_usd": None,
                "updated_at": None,
                "backend": active_backend,
            }
        raw_cap, updated_at = tuple(row)
        return {
            "workspace_id": workspace_id,
            "monthly_budget_usd": round(float(raw_cap), 2) if raw_cap is not None else None,
            "updated_at": updated_at,
            "backend": active_backend,
        }
    except Exception as exc:
        logger.warning("Failed to load workspace policy (%s)", exc)
        return {
            "workspace_id": workspace_id,
            "monthly_budget_usd": None,
            "updated_at": None,
            "backend": backend,
        }


def upsert_workspace_policy(
    monthly_budget_usd: Optional[float],
    workspace_id: str = "default",
) -> dict[str, Any]:
    """Create or update the workspace default monthly budget cap."""
    backend, _ = _get_backend_config()
    now = _utc_now_iso()
    cap_val = round(float(monthly_budget_usd), 2) if monthly_budget_usd is not None else None
    upsert_sql = """
        INSERT INTO workspace_policies (workspace_id, monthly_budget_usd, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT (workspace_id) DO UPDATE SET
            monthly_budget_usd = EXCLUDED.monthly_budget_usd,
            updated_at = EXCLUDED.updated_at
    """
    try:
        with _open_connection(ensure_schema=True) as (conn, active_backend):
            with conn.cursor() if active_backend == "postgres" else _sqlite_cursor(conn) as cur:
                cur.execute(_adapt_sql(upsert_sql, active_backend), (workspace_id, cap_val, now))
            conn.commit()
        return {
            "workspace_id": workspace_id,
            "monthly_budget_usd": cap_val,
            "updated_at": now,
            "backend": active_backend,
            "persisted": True,
        }
    except Exception as exc:
        logger.warning("Failed to upsert workspace policy (%s)", exc)
        return {
            "workspace_id": workspace_id,
            "monthly_budget_usd": cap_val,
            "updated_at": now,
            "backend": backend,
            "persisted": False,
        }
