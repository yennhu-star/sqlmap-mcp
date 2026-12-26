from fastmcp import FastMCP
from urllib.parse import urlencode, urlparse
from pathlib import Path
from datetime import datetime
import subprocess, sys, sqlite3, json
import requests

mcp = FastMCP("SQLMap Controlled Security Testing MCP")

BASE_DIR = Path(__file__).resolve().parent
SQLMAP = str(BASE_DIR / "sqlmap" / "sqlmap.py")
AUDIT_DB = str(BASE_DIR / "mcp_audit.db")

# Security & Policy Configuration
ALLOWED_HOSTS = {"127.0.0.1:5000", "localhost:5000"}
ALLOWED_ENDPOINTS = {"/item", "/vuln_item"}
ALLOWED_PARAMS = {"id"}
MAX_VALUE_LEN = 100
MAX_LEVEL = 2
MAX_RISK = 1

def init_audit_db():
    with sqlite3.connect(AUDIT_DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                tool_name TEXT,
                target TEXT,
                params TEXT,
                decision TEXT,
                reason TEXT,
                status TEXT
            )
        """)

def log_audit(tool_name: str, target: str, params: dict, decision: str, reason: str, status: str):
    init_audit_db()
    with sqlite3.connect(AUDIT_DB) as conn:
        conn.execute(
            "INSERT INTO audit_logs (timestamp, tool_name, target, params, decision, reason, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                datetime.utcnow().isoformat() + "Z",
                tool_name,
                target,
                json.dumps(params, ensure_ascii=False),
                decision,
                reason,
                status
            )
        )

def validate_policy(target_url: str, param: str, value: str, level: int, risk: int):
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or parsed.netloc not in ALLOWED_HOSTS:
        return False, f"Target host '{parsed.netloc}' is not in Domain/IP Allowlist."
    if parsed.path not in ALLOWED_ENDPOINTS:
        return False, f"Endpoint '{parsed.path}' is not permitted by Security Policy."
    if param not in ALLOWED_PARAMS:
        return False, f"Parameter '{param}' is blocked. Allowed: {sorted(ALLOWED_PARAMS)}"
    if len(value) > MAX_VALUE_LEN:
        return False, f"Value length exceeds maximum limit ({MAX_VALUE_LEN} chars)."
    if not (1 <= level <= MAX_LEVEL):
        return False, f"Level {level} exceeds policy cap (max {MAX_LEVEL})."
    if not (1 <= risk <= MAX_RISK):
        return False, f"Risk {risk} exceeds policy cap (max {MAX_RISK})."
    return True, "Policy check passed"

@mcp.tool()
def lab_health(target_url: str = "http://127.0.0.1:5000/item") -> dict:
    """Check whether an allowlisted local Flask lab endpoint is available."""
    parsed = urlparse(target_url)
    if parsed.netloc not in ALLOWED_HOSTS:
        msg = f"Target '{parsed.netloc}' rejected by Allowlist."
        log_audit("lab_health", target_url, {}, "DENIED", msg, "blocked")
        return {"status": "denied", "message": msg}
    try:
        response = requests.get(f"{target_url}?id=1", timeout=5)
        status = "online" if response.ok else "error"
        log_audit("lab_health", target_url, {}, "ALLOWED", "Health check executed", status)
        return {"status": status, "target": target_url, "http_status": response.status_code}
    except requests.RequestException as exc:
        log_audit("lab_health", target_url, {}, "ALLOWED", str(exc), "offline")
        return {"status": "offline", "error": str(exc)}

@mcp.tool()
def scan_sql_injection(
    target_url: str = "http://127.0.0.1:5000/item",
    param: str = "id",
    value: str = "1",
    level: int = 1,
    risk: int = 1
) -> dict:
    """Run a controlled SQLMap check against an authorized local lab endpoint."""
    req_params = {"param": param, "value": value, "level": level, "risk": risk}
    allowed, reason = validate_policy(target_url, param, value, level, risk)
    if not allowed:
        log_audit("scan_sql_injection", target_url, req_params, "DENIED", reason, "blocked")
        return {"status": "denied", "policy_decision": "DENIED", "message": reason}

    full_url = f"{target_url}?{urlencode({param: value})}"
    command = [
    sys.executable, SQLMAP,
    "-u", full_url,
    "-p", param,
    "--batch",
    "--dbms=SQLite",
    "--technique=BEU",
    f"--level={level}",
    f"--risk={risk}",
    "--timeout=5",
    "--retries=0",
    "--threads=1",
    "--flush-session"
    ]
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120
        )
        output = (result.stdout + "\n" + result.stderr)[-10000:]
        lower_out = output.lower()
        not_injectable = (
            "does not seem to be injectable" in lower_out
            or "do not appear to be injectable" in lower_out
            or "all tested parameters do not appear to be injectable" in lower_out
        )
        confirmed_vuln = (
            "sqlmap identified the following injection point" in lower_out
            or "resumed the following injection point" in lower_out
            or "is vulnerable" in lower_out
        )
        vulnerable = confirmed_vuln and not not_injectable
        log_audit("scan_sql_injection", full_url, req_params, "ALLOWED", reason, "completed")
        return {
            "status": "completed",
            "policy_decision": "ALLOWED",
            "target": full_url,
            "vulnerable_detected": vulnerable,
            "return_code": result.returncode,
            "result": output
        }
    except subprocess.TimeoutExpired:
        log_audit("scan_sql_injection", full_url, req_params, "ALLOWED", "Timeout 120s", "timeout")
        return {"status": "timeout", "message": "SQLMap exceeded 120 seconds"}
    except OSError as exc:
        log_audit("scan_sql_injection", full_url, req_params, "ALLOWED", str(exc), "error")
        return {"status": "error", "message": str(exc)}

@mcp.tool()
def get_audit_logs(limit: int = 10) -> dict:
    """Retrieve recent security audit logs from SQLite."""
    init_audit_db()
    safe_limit = max(1, min(limit, 50))
    with sqlite3.connect(AUDIT_DB) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, timestamp, tool_name, target, params, decision, reason, status FROM audit_logs ORDER BY id DESC LIMIT ?",
            (safe_limit,)
        ).fetchall()
    return {"status": "ok", "count": len(rows), "logs": [dict(r) for r in rows]}

if __name__ == "__main__":
    init_audit_db()
    mcp.run(transport="stdio")