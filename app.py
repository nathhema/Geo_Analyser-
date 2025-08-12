"""
app.py

Flask server exposing a single POST /analyze endpoint that accepts JSON:
{ "url": "https://example.com" }

It returns a structured JSON response from the analysis engine.
"""
from __future__ import annotations

from flask import Flask, request, jsonify
from analysis_engine import run_full_analysis

app = Flask(__name__)


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    url = data.get("url") if isinstance(data, dict) else None

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Field 'url' is required in JSON body."}), 400

    try:
        result = run_full_analysis(url.strip())
        return jsonify(result), 200
    except Exception:
        return jsonify({"error": "Could not analyze the provided URL."}), 400


if __name__ == "__main__":
    # For local development; in production, run with gunicorn
    # e.g., gunicorn -w 2 -b 0.0.0.0:8000 app:app
    app.run(host="0.0.0.0", port=8000, debug=False)