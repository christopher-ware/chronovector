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
async def health():
    async with httpx.AsyncClient() as client:
        try:
            r = await client.get(f"{API_URL}/api/v1/health", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"status": "error", "message": str(e)}


@app.route("/api/alerts")
async def alerts():
    async with httpx.AsyncClient() as client:
        try:
            r = await client.get(f"{API_URL}/api/v1/alerts/live", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"alerts": [], "error": str(e)}


@app.route("/api/sources")
async def sources():
    async with httpx.AsyncClient() as client:
        try:
            r = await client.get(f"{API_URL}/api/v1/sources", timeout=5.0)
            return r.json()
        except Exception as e:
            return {"sources": [], "error": str(e)}


@app.route("/api/query", methods=["POST"])
async def query():
    data = request.json
    async with httpx.AsyncClient() as client:
        try:
            r = await client.post(
                f"{API_URL}/api/v1/query/natural",
                json={"query": data.get("query", ""), "max_results": 10},
                timeout=30.0
            )
            return r.json()
        except Exception as e:
            return {"error": str(e)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8002)
