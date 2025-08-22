from flask import Flask, request, jsonify
from flask_cors import CORS

from analysis_engine import run_full_analysis

app = Flask(__name__)
CORS(app)


@app.route("/analyze", methods=["POST"])
def analyze():
    try:
        data = request.get_json(silent=True) or {}
        url = data.get("url") if isinstance(data, dict) else None
        if not url or not isinstance(url, str):
            return jsonify({"error": "Missing or invalid 'url' in request body."}), 400

        report = run_full_analysis(url)
        return jsonify(report), 200
    except Exception as exc:
        return jsonify({"error": "Analysis failed", "details": str(exc)}), 500


if __name__ == "__main__":
    # For local development
    app.run(host="0.0.0.0", port=8000, debug=True)