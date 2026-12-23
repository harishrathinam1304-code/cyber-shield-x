
import os
import re
from datetime import datetime

from database.db import init_db, add_event


LOG_PATTERNS = [
    {
        "pattern": r"failed password|authentication failure|login failed|invalid user",
        "event": "FAILED_LOGIN",
        "severity": "HIGH"
    },
    {
        "pattern": r"critical|fatal|emergency|kernel panic",
        "event": "CRITICAL_ERROR",
        "severity": "CRITICAL"
    },
    {
        "pattern": r"malware|ransomware|unauthorized access",
        "event": "SUSPICIOUS_ACTIVITY",
        "severity": "HIGH"
    },
    {
        "pattern": r"\bwarning\b|\bwarn:",
        "event": "WARNING",
        "severity": "MEDIUM"
    }
]


def scan_log_file(log_path, failed_threshold=3):

    findings = []
    failed_attempts = 0

    if not os.path.isfile(log_path):
        return {"error": "Log file does not exist", "findings": []}

    init_db()

    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as log_file:

            for line_number, line in enumerate(log_file, start=1):

                for rule in LOG_PATTERNS:

                    if re.search(rule["pattern"], line, re.IGNORECASE):

                        finding = {
                            "line": line_number,
                            "event": rule["event"],
                            "severity": rule["severity"],
                            "log_entry": line.strip()
                        }

                        findings.append(finding)

                        add_event(
                            rule["event"],
                            rule["severity"],
                            f"Line {line_number}: {line.strip()}"
                        )

                        if rule["event"] == "FAILED_LOGIN":
                            failed_attempts += 1

                        break

        if failed_attempts >= failed_threshold:

            finding = {
                "line": None,
                "event": "MULTIPLE_FAILED_LOGINS",
                "severity": "CRITICAL",
                "description": f"{failed_attempts} failed login attempts detected"
            }

            findings.append(finding)

            add_event(
                "MULTIPLE_FAILED_LOGINS",
                "CRITICAL",
                finding["description"]
            )

        return {
            "scan_time": datetime.now().isoformat(),
            "log_file": os.path.abspath(log_path),
            "total_events": len(findings),
            "failed_login_attempts": failed_attempts,
            "findings": findings
        }

    except OSError as error:
        return {"error": str(error), "findings": []}

