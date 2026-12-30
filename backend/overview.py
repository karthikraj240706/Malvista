"""Builds the numbers shown on the Overview page from the saved investigations.
Nothing here is made up: every figure is counted from the database, the YARA rule files or the model status."""
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from backend import config
from backend.database import db
from backend.ml.predict import ml_status

BANDS = ["Low", "Guarded", "Moderate", "High", "Critical"]
SAMPLE = 200   # indicators, file types and YARA detections come from this many recent analyses
RECENT = 8
DAYS = 14
TOP_INDICATORS = 8
RULE_DECLARATION = re.compile(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+\w+")


def _system_info():
    """Counts and sizes only. No file paths are exposed."""
    rule_files = sorted(config.YARA_RULES_DIR.glob("*.yar"))
    rules = 0
    for path in rule_files:
        try:
            rules += len(RULE_DECLARATION.findall(path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    try:
        database_bytes = config.DB_PATH.stat().st_size
    except OSError:
        database_bytes = 0
    pending = len(list(config.UPLOAD_DIR.glob("*.upload"))) if config.UPLOAD_DIR.exists() else 0
    ml = ml_status()
    return {
        "version": config.APP_VERSION,
        "max_upload_mb": config.MAX_UPLOAD_MB,
        "yara_rule_files": len(rule_files),
        "yara_rules": rules,
        "database_bytes": database_bytes,
        "pending_uploads": pending,
        "ml_state": ml["state"],
    }


def _activity(today, db_path):
    days = [(today - timedelta(days=DAYS - 1 - i)).isoformat() for i in range(DAYS)]
    counts = db.count_by_day(days[0], db_path)
    return [{"date": day, "count": counts.get(day, 0)} for day in days]


def build_overview(db_path=None, today=None):
    now = datetime.now(timezone.utc)
    today = today or now.date()
    stats = db.stats(db_path)
    rows = db.list_overview_rows(SAMPLE, db_path)

    indicators, file_types, yara = Counter(), Counter(), []
    for row in rows:
        if row["kind"] == "triage":
            labels = {f.get("label") for f in row["findings"] if isinstance(f, dict) and f.get("label")}
            file_types[row["detected_label"] or "Unrecognized file"] += 1
        else:
            labels = {
                f.get("label") for f in row["factors"]
                if isinstance(f, dict) and f.get("points", 0) > 0 and f.get("label")
            }
            file_types["Windows executable (PE)"] += 1
            for match in row["yara"]:
                if isinstance(match, dict) and len(yara) < RECENT:
                    yara.append({
                        "rule": match.get("rule", ""),
                        "severity": match.get("severity", "info"),
                        "file_name": row["file_name"],
                        "investigation_id": row["investigation_id"],
                        "created_at": row["created_at"],
                    })
        indicators.update(labels)

    kinds = stats["kinds"]
    total = stats["total"]
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "totals": {
            "all": total,
            "executables": total - kinds.get("triage", 0),
            "triage": kinds.get("triage", 0),
            "needs_review": stats["needs_review"],
            "average_score": stats["average_score"],
            "latest_at": stats["latest_at"],
        },
        "risk_distribution": [{"band": band, "count": stats["bands"].get(band, 0)} for band in BANDS],
        "activity": _activity(today, db_path),
        "indicators": [
            {"label": label, "files": count}
            for label, count in sorted(indicators.items(), key=lambda item: (-item[1], item[0]))[:TOP_INDICATORS]
        ],
        "indicator_sample": len(rows),
        "file_types": [
            {"label": label, "count": count}
            for label, count in sorted(file_types.items(), key=lambda item: (-item[1], item[0]))
        ],
        "recent": [
            {key: row[key] for key in ("investigation_id", "created_at", "kind", "file_name", "risk_score", "risk_category")}
            for row in db.list_analyses(RECENT, db_path)
        ],
        "yara": yara,
        "system": _system_info(),
    }