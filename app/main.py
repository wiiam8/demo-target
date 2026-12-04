"""Hardened demo application for SecureFlow remediation testing.

This is a deliberately small Flask application. It preserves the original
/user, /ping, /load and /hash routes while applying safer implementation
patterns. It is a demonstration target, not a complete production service.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

import yaml
from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KiB request-body limit

DB_PATH = Path(os.environ.get("DEMO_DB_PATH", "/tmp/demo-target.db"))
MAX_NAME_LENGTH = 128
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\."
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def get_db_connection() -> sqlite3.Connection:
    """Create the local database and return a connection."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        )
        """
    )
    conn.commit()
    return conn


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    )
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify(error="Request body is too large"), 413


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/user")
def user():
    name = request.args.get("name", "", type=str).strip()
    if not name or len(name) > MAX_NAME_LENGTH:
        return jsonify(error=f"name must contain 1-{MAX_NAME_LENGTH} characters"), 400

    # Bind user input as a parameter; never interpolate it into SQL.
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT id, name FROM users WHERE name = ?",
            (name,),
        ).fetchall()

    return jsonify(users=[{"id": row[0], "name": row[1]} for row in rows])


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1", type=str).strip()
    if not host or len(host) > 253:
        return jsonify(error="Invalid host"), 400

    # Accept an IP address or a DNS hostname only. This also rejects options
    # such as "-c" before the value reaches the operating system.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOSTNAME_RE.fullmatch(host):
            return jsonify(error="host must be a valid IP address or hostname"), 400

    ping_binary = shutil.which("ping")
    if not ping_binary:
        return jsonify(error="Ping utility is not installed"), 503

    try:
        result = subprocess.run(
            [ping_binary, "-c", "1", host],
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except subprocess.TimeoutExpired:
        return jsonify(error="Ping timed out"), 504
    except OSError:
        app.logger.exception("Unable to execute ping")
        return jsonify(error="Ping could not be executed"), 500

    return jsonify(
        host=host,
        reachable=(result.returncode == 0),
        output=(result.stdout or result.stderr)[-2000:],
    ), (200 if result.returncode == 0 else 502)


@app.post("/load")
def load():
    try:
        # safe_load prevents arbitrary Python object construction.
        data = yaml.safe_load(request.get_data(as_text=True))
    except yaml.YAMLError:
        return jsonify(error="Invalid YAML document"), 400

    if data is None:
        return jsonify(error="YAML document is empty"), 400
    if not isinstance(data, (dict, list, str, int, float, bool)):
        return jsonify(error="Unsupported YAML value"), 400

    return jsonify(data=data)


@app.post("/hash")
def digest():
    raw_password = request.get_data()
    if not raw_password:
        return jsonify(error="Request body must not be empty"), 400
    if len(raw_password) > 1024:
        return jsonify(error="Input is too long"), 400

    # Werkzeug's password helper uses a salted, deliberately expensive
    # password-hashing scheme (scrypt by default in supported Werkzeug).
    password_hash = generate_password_hash(raw_password.decode("utf-8", errors="replace"))
    return jsonify(password_hash=password_hash)


if __name__ == "__main__":
    # Development fallback only. The container uses Gunicorn.
    app.run(host="127.0.0.1", port=5000, debug=False)
