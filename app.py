from flask import Flask, request, jsonify
from flask_cors import CORS

from analysis_engine import run_full_analysis

app = Flask(__name__)
CORS(app)


@app.route('/analyze', methods=['POST'])
def analyze():
    try:
        payload = request.get_json(force=True, silent=True) or {}
        url = payload.get('url') if isinstance(payload, dict) else None
        if not url or not isinstance(url, str):
            return jsonify({"error": "Missing or invalid 'url' in JSON body"}), 400
        report = run_full_analysis(url)
        return jsonify(report), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route('/', methods=['GET'])
def root():
    return jsonify({"status": "GEO Analyzer backend running"})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8000, debug=True)