import os
import json
import secrets

from datetime import timedelta
from flask import (
    Flask, render_template, jsonify, request,
    redirect, url_for, session
)
from dotenv import load_dotenv
from werkzeug.security import check_password_hash

from database.db import (
    init_db,
    add_scan_result,
    get_events,
    get_scan_results,
    get_login_attempt_count,
    record_login_failure,
    clear_login_failures
)

from modules.vulnerability_scanner import scan_website
from modules.file_monitor import scan_directory
from modules.log_monitor import scan_log_file
from modules.website_monitor import scan_website_integrity


# =====================================
# CONFIGURATION
# =====================================

load_dotenv()

app = Flask(__name__)

secret_key = os.getenv("SECRET_KEY")
demo_username = os.getenv("DEMO_USERNAME")
demo_password_hash = os.getenv("DEMO_PASSWORD_HASH")

if not secret_key or not demo_username or not demo_password_hash:
    raise RuntimeError(
        "Missing required login configuration."
    )

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv(
        "COOKIE_SECURE", "false"
    ).lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=1024 * 1024
)

init_db()


# =====================================
# SAFE DEMO SCAN LOCATIONS
# =====================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DEMO_FILES_DIR = os.path.realpath(
    os.path.join(BASE_DIR, "demo_data", "files")
)

DEMO_LOG_FILE = os.path.realpath(
    os.path.join(BASE_DIR, "demo_data", "sample.log")
)


# =====================================
# CSRF PROTECTION
# =====================================

def valid_csrf_token(token):
    saved_token = session.get("csrf_token")

    return (
        isinstance(token, str)
        and isinstance(saved_token, str)
        and secrets.compare_digest(token, saved_token)
    )


@app.context_processor
def inject_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return {"csrf_token": session["csrf_token"]}


# =====================================
# AUTHENTICATION PROTECTION
# =====================================

@app.before_request
def protect_application():

    endpoint = request.endpoint
    public_endpoints = {"login", "health", "static"}

    if endpoint in public_endpoints:
        return None

    authenticated = session.get("authenticated") is True

    if not authenticated:

        if request.path.startswith("/api/"):
            return jsonify({
                "error": "Authentication required. Please log in."
            }), 401

        return redirect(url_for("login"))

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:

        token = request.headers.get("X-CSRF-Token")

        if not token:
            token = request.form.get("csrf_token")

        if not valid_csrf_token(token):
            return jsonify({
                "error": "Invalid or missing CSRF token."
            }), 400

    return None


# =====================================
# LOGIN WITH IMPROVED DIAGNOSTICS
# =====================================

@app.route("/login", methods=["GET", "POST"])
def login():

    diagnostic_stage = "starting login"

    try:

        diagnostic_stage = "checking existing session"

        if session.get("authenticated") is True:
            return redirect(url_for("dashboard"))

        diagnostic_stage = "checking CSRF token"

        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)

        if request.method == "POST":

            diagnostic_stage = "validating submitted CSRF token"

            if not valid_csrf_token(
                request.form.get("csrf_token")
            ):
                return render_template(
                    "login.html",
                    error="Invalid login request. Refresh and try again."
                ), 400

            diagnostic_stage = "reading client IP"

            client_ip = request.remote_addr or "unknown"

            diagnostic_stage = "checking login attempt count"

            attempts = get_login_attempt_count(
                client_ip,
                window_seconds=300
            )

            if attempts >= 5:
                return render_template(
                    "login.html",
                    error="Too many attempts. Please wait five minutes."
                ), 429

            diagnostic_stage = "reading submitted credentials"

            username = request.form.get(
                "username", ""
            ).strip()

            password = request.form.get("password", "")

            diagnostic_stage = "verifying password hash"

            password_valid = check_password_hash(
                demo_password_hash,
                password
            )

            diagnostic_stage = "verifying username"

            username_valid = secrets.compare_digest(
                username,
                demo_username
            )

            if username_valid and password_valid:

                diagnostic_stage = "clearing previous login failures"

                clear_login_failures(client_ip)

                diagnostic_stage = "creating authenticated session"

                session.clear()
                session["authenticated"] = True
                session["username"] = demo_username
                session["csrf_token"] = secrets.token_urlsafe(32)
                session.permanent = True

                return redirect(url_for("dashboard"))

            diagnostic_stage = "recording failed login attempt"

            record_login_failure(
                client_ip,
                window_seconds=300
            )

            return render_template(
                "login.html",
                error="Incorrect username or password."
            ), 401

        diagnostic_stage = "rendering login page"

        return render_template("login.html")

    except Exception as exc:

        app.logger.error(
            "CYBERSHIELD_LOGIN_DIAGNOSTIC: "
            "Stage=%s | ErrorType=%s",
            diagnostic_stage,
            type(exc).__name__
        )

        app.logger.exception(
            "CYBERSHIELD_LOGIN_TRACEBACK"
        )

        return render_template(
            "login.html",
            error="A server error occurred. Please try again later."
        ), 500


# =====================================
# LOGOUT
# =====================================

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# =====================================
# DASHBOARD
# =====================================

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


# =====================================
# STATUS
# =====================================

@app.route("/api/status")
def status():

    return jsonify({
        "project": "CyberShield X",
        "status": "running",
        "modules": [
            "Vulnerability Scanner",
            "Log Monitoring",
            "File Integrity Monitoring",
            "Website Integrity Monitoring"
        ]
    })


@app.route("/api/health")
def health():

    return jsonify({
        "status": "healthy",
        "message": "CyberShield X backend is operational"
    })


# =====================================
# VULNERABILITY SCANNER
# =====================================

@app.route("/api/scan", methods=["POST"])
def run_scan():

    data = request.get_json(silent=True) or {}
    target = data.get("target", "")

    if not isinstance(target, str) or not target.strip():
        return jsonify({
            "error": "Please provide a valid website address"
        }), 400

    target = target.strip()

    if len(target) > 2048:
        return jsonify({
            "error": "Website address is too long"
        }), 400

    result = scan_website(target)

    if "error" in result:
        return jsonify(result), 400

    findings = result.get("findings", [])

    add_scan_result(
        result.get("target", target),
        "Vulnerability Assessment",
        json.dumps(findings)
    )

    return jsonify(result), 200


# =====================================
# FILE INTEGRITY MONITOR
# =====================================

@app.route("/api/file-scan", methods=["POST"])
def file_scan():

    directory = DEMO_FILES_DIR

    if not os.path.isdir(directory):
        return jsonify({
            "error": "Demo directory does not exist"
        }), 400

    try:
        result = scan_directory(directory)

        if "error" in result:
            return jsonify(result), 400

        findings = result.get("findings", [])

        add_scan_result(
            "Demo Files",
            "File Integrity Scan",
            json.dumps(findings)
        )

        result["status"] = "success"
        result["total_findings"] = len(findings)

        return jsonify(result), 200

    except Exception:
        app.logger.exception("File scan failed")
        return jsonify({
            "error": "File scan failed"
        }), 500


# =====================================
# LOG MONITOR
# =====================================

@app.route("/api/log-scan", methods=["POST"])
def log_scan():

    log_path = DEMO_LOG_FILE

    if not os.path.isfile(log_path):
        return jsonify({
            "error": "Demo log file does not exist"
        }), 400

    try:
        result = scan_log_file(log_path)

        if "error" in result:
            return jsonify(result), 400

        findings = result.get("findings", [])

        add_scan_result(
            "Demo Security Log",
            "Log Monitoring Scan",
            json.dumps(findings)
        )

        return jsonify(result), 200

    except Exception:
        app.logger.exception("Log scan failed")
        return jsonify({
            "error": "Log scan failed"
        }), 500


# =====================================
# WEBSITE INTEGRITY MONITOR
# =====================================

@app.route("/api/website-monitor", methods=["POST"])
def website_monitor():

    data = request.get_json(silent=True) or {}
    target = data.get("target", "")

    if not isinstance(target, str) or not target.strip():
        return jsonify({
            "error": "Please provide a valid website URL"
        }), 400

    target = target.strip()

    if len(target) > 2048:
        return jsonify({
            "error": "Website URL is too long"
        }), 400

    result = scan_website_integrity(target)

    if "error" in result:
        return jsonify(result), 400

    findings = result.get("findings", [])

    add_scan_result(
        target,
        "Website Integrity Scan",
        json.dumps(findings)
    )

    return jsonify(result), 200


# =====================================
# DASHBOARD STATISTICS
# =====================================

@app.route("/api/dashboard")
def dashboard_stats():

    scans = get_scan_results()

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "CRITICAL": 0
    }

    total_findings = 0
    recent_scans = []

    for scan in scans:

        try:
            findings = json.loads(scan["findings"] or "[]")

            if not isinstance(findings, list):
                findings = []

        except (ValueError, TypeError):
            findings = []

        total_findings += len(findings)

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            severity = finding.get(
                "severity", ""
            ).upper()

            if severity in severity_counts:
                severity_counts[severity] += 1

        if len(recent_scans) < 10:
            recent_scans.append({
                "id": scan["id"],
                "target": scan["target"],
                "scan_type": scan["scan_type"],
                "created_at": scan["created_at"],
                "total_findings": len(findings)
            })

    return jsonify({
        "total_scans": len(scans),
        "total_findings": total_findings,
        "severity_counts": severity_counts,
        "recent_scans": recent_scans
    })


# =====================================
# SECURITY EVENTS
# =====================================

@app.route("/api/events")
def security_events():

    events = get_events()

    return jsonify({
        "total": len(events),
        "events": events
    })


# =====================================
# START SERVER
# =====================================

if __name__ == "__main__":

    print("===================================")
    print(" CYBERSHIELD X SECURITY PLATFORM")
    print("===================================")
    print("Dashboard: http://127.0.0.1:5000")
    print("Login: http://127.0.0.1:5000/login")
    print("===================================")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )
