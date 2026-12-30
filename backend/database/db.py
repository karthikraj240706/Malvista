"""SQLite storage for completed analyses (Windows executable analyses and basic triage results).
Only analysis results are stored, never the uploaded files. All queries are parameterized."""
import json
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from backend import config

ID_PATTERN = re.compile(r"^MV-\d{8}-[0-9A-F]{6}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    investigation_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'pe',
    file_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_category TEXT NOT NULL,
    dna_id TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_sha256 ON analyses (sha256);
"""

SUMMARY_COLUMNS = (
    "investigation_id, created_at, kind, file_name, size_bytes, sha256, risk_score, risk_category, dna_id"
)


def _connect(db_path=None):
    conn = sqlite3.connect(str(db_path or config.DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path=None):
    with closing(_connect(db_path)) as conn, conn:
        conn.executescript(SCHEMA)
        columns = [row["name"] for row in conn.execute("PRAGMA table_info(analyses)")]
        if "kind" not in columns:  # an older database: upgrade it, keeping every saved analysis
            conn.execute("ALTER TABLE analyses ADD COLUMN kind TEXT NOT NULL DEFAULT 'pe'")


def new_investigation_id():
    return f"MV-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"


def save_analysis(result, db_path=None):
    """Store one analysis result (executable analysis or triage). Returns (investigation_id, created_at)."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    payload = json.dumps(result, separators=(",", ":"))
    kind = result.get("kind", "pe")
    dna_id = result["dna"]["id"] if kind == "pe" else "N/A"
    for _ in range(5):
        investigation_id = new_investigation_id()
        try:
            with closing(_connect(db_path)) as conn, conn:
                conn.execute(
                    "INSERT INTO analyses (investigation_id, created_at, kind, file_name, size_bytes, sha256, md5, "
                    "risk_score, risk_category, dna_id, result_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        investigation_id,
                        created_at,
                        kind,
                        result["file_name"],
                        int(result["size_bytes"]),
                        result["sha256"],
                        result["md5"],
                        int(result["risk"]["score"]),
                        result["risk"]["category"],
                        dna_id,
                        payload,
                    ),
                )
            return investigation_id, created_at
        except sqlite3.IntegrityError:
            continue  # the random ID was already taken, so pick another
    raise RuntimeError("Could not allocate an investigation ID.")


def list_analyses(limit=100, db_path=None):
    """Short summaries of saved analyses, newest first."""
    limit = max(1, min(int(limit), 500))
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            f"SELECT {SUMMARY_COLUMNS} FROM analyses ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_analysis(investigation_id, db_path=None):
    """The full stored analysis, or None if the ID is malformed or unknown."""
    if not isinstance(investigation_id, str) or not ID_PATTERN.match(investigation_id):
        return None
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT investigation_id, created_at, kind, result_json FROM analyses WHERE investigation_id = ?",
            (investigation_id,),
        ).fetchone()
    if row is None:
        return None
    result = json.loads(row["result_json"])
    result["investigation_id"] = row["investigation_id"]
    result["created_at"] = row["created_at"]
    result["kind"] = row["kind"]
    return result


def delete_analysis(investigation_id, db_path=None):
    """Delete one saved analysis. Returns True if something was deleted."""
    if not isinstance(investigation_id, str) or not ID_PATTERN.match(investigation_id):
        return False
    with closing(_connect(db_path)) as conn, conn:
        cursor = conn.execute("DELETE FROM analyses WHERE investigation_id = ?", (investigation_id,))
        return cursor.rowcount > 0


def stats(db_path=None):
    """Exact counts over every saved analysis, for the Overview page."""
    with closing(_connect(db_path)) as conn:
        total, needs_review, average, latest = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN risk_score >= 40 THEN 1 ELSE 0 END), 0), "
            "AVG(risk_score), MAX(created_at) FROM analyses"
        ).fetchone()
        kinds = {row[0]: row[1] for row in conn.execute("SELECT kind, COUNT(*) FROM analyses GROUP BY kind")}
        bands = {
            row[0]: row[1]
            for row in conn.execute("SELECT risk_category, COUNT(*) FROM analyses GROUP BY risk_category")
        }
    return {
        "total": total,
        "needs_review": needs_review,
        "average_score": round(average, 1) if average is not None else None,
        "latest_at": latest,
        "kinds": kinds,
        "bands": bands,
    }


def count_by_day(since_day, db_path=None):
    """{'YYYY-MM-DD': number of analyses} for every day from since_day onwards (UTC)."""
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS n FROM analyses "
            "WHERE substr(created_at, 1, 10) >= ? GROUP BY day",
            (since_day,),
        ).fetchall()
    return {row["day"]: row["n"] for row in rows}


def _loads(text):
    try:
        return json.loads(text) if text else None
    except ValueError:
        return None


def _as_list(value):
    return value if isinstance(value, list) else []


def list_overview_rows(limit=200, db_path=None):
    """The small parts of the most recent analyses that the Overview needs, without loading whole results."""
    limit = max(1, min(int(limit), 500))
    with closing(_connect(db_path)) as conn:
        try:
            rows = conn.execute(
                "SELECT investigation_id, created_at, kind, file_name, "
                "json_extract(result_json, '$.risk.factors') AS factors, "
                "json_extract(result_json, '$.findings') AS findings, "
                "json_extract(result_json, '$.yara.matches') AS yara, "
                "json_extract(result_json, '$.detected.label') AS detected_label "
                "FROM analyses ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
            extracted = True
        except sqlite3.OperationalError:  # this SQLite build has no JSON functions: parse in Python instead
            rows = conn.execute(
                "SELECT investigation_id, created_at, kind, file_name, result_json "
                "FROM analyses ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (min(limit, 100),),
            ).fetchall()
            extracted = False

    result = []
    for row in rows:
        if extracted:
            factors, findings = _loads(row["factors"]), _loads(row["findings"])
            yara, label = _loads(row["yara"]), row["detected_label"]
        else:
            data = _loads(row["result_json"]) or {}
            factors = (data.get("risk") or {}).get("factors")
            findings = data.get("findings")
            yara = (data.get("yara") or {}).get("matches")
            label = (data.get("detected") or {}).get("label")
        result.append({
            "investigation_id": row["investigation_id"],
            "created_at": row["created_at"],
            "kind": row["kind"],
            "file_name": row["file_name"],
            "factors": _as_list(factors),
            "findings": _as_list(findings),
            "yara": _as_list(yara),
            "detected_label": label,
        })
    return result