"""
app.py — Flask Web Application
--------------------------------
Serves the password analyzer as a web application.
Routes:
    GET  /          → Main UI page
    POST /analyze   → JSON API endpoint
    GET  /health    → Health check
"""

from flask import Flask, render_template, request, jsonify
from analyzer import PasswordAnalyzer

app = Flask(__name__)
analyzer = PasswordAnalyzer()


@app.route("/")
def index():
    """Render the main password analyzer UI."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Analyze a password and return JSON results.

    Request body (JSON):
        { "password": "mypassword123" }

    Response (JSON):
        Full analysis dict from PasswordAnalyzer.analyze()
    """
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    # Security: limit input length to prevent DoS
    if len(password) > 512:
        return jsonify({"error": "Password too long (max 512 characters)"}), 400

    result = analyzer.analyze(password)
    return jsonify(result)


@app.route("/health")
def health():
    """Simple health check endpoint."""
    return jsonify({"status": "ok", "service": "password-analyzer"})


if __name__ == "__main__":
    print("🔐 Password Strength Analyzer — Web Server")
    print("   Running at: http://127.0.0.1:5000")
    print("   Press Ctrl+C to stop\n")
    app.run(debug=True, host="127.0.0.1", port=5000)
