"""Central configuration for MALVISTA. Every tunable value lives here."""
from pathlib import Path

APP_NAME = "MALVISTA"
APP_VERSION = "0.1.0"
TAGLINE = "Don't just detect malware. Understand its intentions."

BASE_DIR = Path(__file__).resolve().parent.parent

# Uploads are stored OUTSIDE the public frontend directory.
STORAGE_DIR = BASE_DIR / "storage"
UPLOAD_DIR = STORAGE_DIR / "uploads"
DB_PATH = STORAGE_DIR / "malvista.db"
FRONTEND_DIR = BASE_DIR / "frontend"
YARA_RULES_DIR = BASE_DIR / "yara_rules"

# Upload restrictions
MAX_UPLOAD_MB = 20
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
ALLOWED_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".bin"}

# Risk engine: points per finding, and a cap per indicator group.
# No cap is above 30, so no single group can reach the High band (60).
RISK_WEIGHTS = {
    "combo_high": 20, "combo_medium": 15, "combo_low": 8, "combo_cap": 30,
    "capability_per_category": 1, "capability_cap": 6,
    "high_entropy_per_section": 8, "high_entropy_cap": 16,
    "wx_per_section": 10, "wx_cap": 20,
    "yara_high": 20, "yara_medium": 12, "yara_low": 5, "yara_info": 0, "yara_cap": 30,
    "string_powershell": 8, "string_cmd": 6, "string_persistence": 6,
    "string_ip": 4, "string_keyword": 2, "string_cap": 20,
    "anomaly_no_sections": 5, "anomaly_zero_entry": 5,
    "anomaly_uncommon_name_each": 1, "anomaly_cap": 10,
    "packing_few_imports": 8, "packing_few_imports_below": 20,
    "packing_high_file_entropy": 4, "packing_file_entropy_at": 7.2, "packing_cap": 10,
}

# Score bands, highest first: (minimum score, name)
RISK_BANDS = [(80, "Critical"), (60, "High"), (40, "Moderate"), (20, "Guarded"), (0, "Low")]

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)