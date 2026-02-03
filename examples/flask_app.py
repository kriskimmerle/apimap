"""Example Flask application with various security patterns."""

from flask import Flask, request, jsonify, g
from functools import wraps

app = Flask(__name__)


# Auth decorator
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not g.user:
            return jsonify({"error": "unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not g.user or not g.user.is_admin:
            return jsonify({"error": "forbidden"}), 403
        return f(*args, **kwargs)
    return decorated


# Public endpoints (OK to be unauthenticated)
@app.route("/health")
def health_check():
    return jsonify({"status": "ok"})


@app.route("/login", methods=["POST"])
def login():
    data = request.json
    return jsonify({"token": "..."})


# Protected endpoints
@app.route("/api/users", methods=["GET"])
@login_required
def list_users():
    return jsonify({"users": []})


@app.route("/api/users/<int:user_id>", methods=["GET"])
@login_required
def get_user(user_id):
    return jsonify({"id": user_id})


@app.route("/api/users", methods=["POST"])
@login_required
def create_user():
    data = request.json  # No validation!
    return jsonify(data), 201


# PROBLEM: No auth on sensitive endpoint
@app.route("/api/settings", methods=["GET", "PUT"])
def update_settings():
    if request.method == "PUT":
        data = request.json
    return jsonify({"settings": {}})


# PROBLEM: Admin endpoint without auth
@app.route("/admin/dashboard")
def admin_dashboard():
    return jsonify({"stats": {}})


# PROBLEM: Debug endpoint
@app.route("/debug/info")
def debug_info():
    import sys
    return jsonify({"python": sys.version, "path": sys.path})


# Deprecated endpoint
@app.route("/api/v1/legacy")
@login_required
def legacy_endpoint():
    """Deprecated: use /api/v2/modern instead."""
    return jsonify({"version": 1})
