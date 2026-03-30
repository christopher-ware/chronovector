from flask import Flask, render_template, request, jsonify
import httpx
import os

app = Flask(__name__)

API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/help")
def help():
    return render_template("runbook.html")


@app.route("/api/health")
def health():
    with httpx.Client() as client:
        try:
            r = client.get(f"{API_URL}/api/v1/health", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"status": "error", "message": str(e)}


@app.route("/api/alerts")
def alerts():
    with httpx.Client() as client:
        try:
            r = client.get(f"{API_URL}/api/v1/alerts/live", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"alerts": [], "error": str(e)}


@app.route("/api/sources")
def sources():
    with httpx.Client() as client:
        try:
            r = client.get(f"{API_URL}/api/v1/sources", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"sources": [], "error": str(e)}


@app.route("/api/query", methods=["POST"])
def query():
    data = request.json
    with httpx.Client() as client:
        try:
            r = client.post(
                f"{API_URL}/api/v1/query/natural",
                json={"query": data.get("query", ""), "max_results": 10},
                timeout=30.0
            )
            return r.json()
        except Exception as e:
            return {"error": str(e)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8002)
