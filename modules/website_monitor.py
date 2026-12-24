
import os
import json
import hashlib
import tempfile

from datetime import datetime
from dotenv import load_dotenv

from database.db import init_db, add_event
from modules.url_safety import safe_fetch, UnsafeURL

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR = os.getenv("CYBERSHIELD_DATA_DIR", "").strip()

if not DATA_DIR:
    DATA_DIR = os.path.join(BASE_DIR, "database")

BASELINE_FILE = os.path.join(DATA_DIR, "website_baselines.json")


def load_baselines():
    if not os.path.exists(BASELINE_FILE):
        return {}

    try:
        with open(BASELINE_FILE, "r") as file:
            data = json.load(file)
            return data if isinstance(data, dict) else {}

    except (OSError, json.JSONDecodeError):
        return {}


def save_baselines(baselines):
    os.makedirs(DATA_DIR, exist_ok=True)

    fd, temp_path = tempfile.mkstemp(dir=DATA_DIR)

    try:
        with os.fdopen(fd, "w") as file:
            json.dump(baselines, file, indent=4)

        os.replace(temp_path, BASELINE_FILE)

    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def scan_website_integrity(url, baseline_id=None):
    url = url.strip() if isinstance(url, str) else ""

    if not url:
        return {
            "error": "Please provide a website URL",
            "findings": []
        }

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        response = safe_fetch(url)

    except UnsafeURL as error:
        return {
            "error": str(error),
            "findings": []
        }

    except Exception:
        return {
            "error": "Website request failed",
            "findings": []
        }

    init_db()

    content_hash = hashlib.sha256(
        response["content"]
    ).hexdigest()

    status_code = response["status_code"]
    baselines = load_baselines()
    owner_key = (
        hashlib.sha256(str(baseline_id).encode("utf-8")).hexdigest()
        if baseline_id
        else "legacy"
    )
    baseline_key = f"{owner_key}:{url}"
    previous = baselines.get(baseline_key)

    findings = []

    if previous is None:
        status = "BASELINE_CREATED"

    else:
        status = "UNCHANGED"

        if previous.get("content_hash") != content_hash:
            status = "CONTENT_CHANGED"

            finding = {
                "event": "WEBSITE_CONTENT_CHANGED",
                "severity": "HIGH",
                "description": f"Website content changed: {url}"
            }

            findings.append(finding)

            add_event(
                finding["event"],
                finding["severity"],
                finding["description"]
            )

        if previous.get("status_code") != status_code:
            status = "STATUS_CHANGED"

            finding = {
                "event": "WEBSITE_STATUS_CHANGED",
                "severity": "MEDIUM",
                "description": (
                    f"HTTP status changed from "
                    f"{previous.get('status_code')} to {status_code}"
                )
            }

            findings.append(finding)

            add_event(
                finding["event"],
                finding["severity"],
                f"HTTP status changed for {url}: "
                f"{previous.get('status_code')} to {status_code}"
            )

    baselines[baseline_key] = {
        "content_hash": content_hash,
        "status_code": status_code,
        "updated_at": datetime.now().isoformat()
    }

    save_baselines(baselines)

    return {
        "scan_time": datetime.now().isoformat(),
        "website": url,
        "final_url": response["final_url"],
        "http_status": status_code,
        "content_hash": content_hash,
        "status": status,
        "findings": findings
    }
