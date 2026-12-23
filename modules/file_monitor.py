import os
import hashlib
import json
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_DIR = os.path.join(BASE_DIR, "database", "file_hashes")


def calculate_hash(filepath):
    sha256 = hashlib.sha256()

    try:
        with open(filepath, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError:
        return None


def get_baseline_path(directory):
    directory = os.path.realpath(directory)
    directory_hash = hashlib.sha256(
        directory.encode("utf-8")
    ).hexdigest()

    os.makedirs(BASELINE_DIR, exist_ok=True)

    return os.path.join(BASELINE_DIR, directory_hash + ".json")


def load_hashes(directory):
    baseline_path = get_baseline_path(directory)

    if not os.path.exists(baseline_path):
        return {}

    try:
        with open(baseline_path, "r") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return {}


def save_hashes(directory, hashes):
    baseline_path = get_baseline_path(directory)

    with open(baseline_path, "w") as file:
        json.dump(hashes, file, indent=4)


def scan_directory(directory):
    directory = os.path.realpath(directory)

    results = []
    current_hashes = {}

    if not os.path.isdir(directory):
        return {
            "error": "Directory does not exist",
            "findings": []
        }

    previous_hashes = load_hashes(directory)

    for root, dirs, files in os.walk(directory):

        dirs[:] = [
            d for d in dirs
            if d not in {".git", "venv", "__pycache__"}
        ]

        for filename in files:
            filepath = os.path.join(root, filename)

            file_hash = calculate_hash(filepath)

            if file_hash is None:
                continue

            relative_path = os.path.relpath(filepath, directory)

            current_hashes[relative_path] = file_hash

            if relative_path not in previous_hashes:
                results.append({
                    "file": relative_path,
                    "status": "NEW",
                    "severity": "LOW"
                })

            elif previous_hashes[relative_path] != file_hash:
                results.append({
                    "file": relative_path,
                    "status": "MODIFIED",
                    "severity": "HIGH"
                })

    for filepath in previous_hashes:
        if filepath not in current_hashes:
            results.append({
                "file": filepath,
                "status": "DELETED",
                "severity": "HIGH"
            })

    save_hashes(directory, current_hashes)

    return {
        "scan_time": datetime.now().isoformat(),
        "directory": directory,
        "total_files": len(current_hashes),
        "findings": results
    }
