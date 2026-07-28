import time
import threading
import urllib.request
import uvicorn
from fastapi import FastAPI
from fastapi.responses import JSONResponse

app = FastAPI()

# Mock DNS zone: subdomains of example.com that "exist" on this server.
# Includes sensitive management subdomains alongside generic ones so the
# tool's severity classification can be properly exercised.
ZONE = {
    "www":      "127.0.0.1",
    "mail":     "127.0.0.2",
    "api":      "127.0.0.3",
    "admin":    "127.0.0.4",
    "dev":      "127.0.0.5",
    "staging":  "127.0.0.6",
    "db":       "127.0.0.7",
    "internal": "127.0.0.8",
    "vpn":      "127.0.0.9",
    "test":     "127.0.0.10",
}

DOMAIN = "example.com"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/resolve")
def resolve(name: str):
    """Mock DNS-over-HTTP resolver.

    Accepts a fully-qualified name like 'admin.example.com' or a bare
    subdomain label like 'admin'.  Returns 200 + address on success,
    404 + NXDOMAIN on failure.
    """
    subdomain = name
    suffix = "." + DOMAIN
    if subdomain.endswith(suffix):
        subdomain = subdomain[: -len(suffix)]

    if subdomain in ZONE:
        return {
            "name": name,
            "subdomain": subdomain,
            "address": ZONE[subdomain],
            "ttl": 300,
        }

    return JSONResponse(
        status_code=404,
        content={"error": "NXDOMAIN", "name": name},
    )


def start(port: int = 3000):
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    for _ in range(20):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
            break
        except Exception:
            time.sleep(0.2)

    return server


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=3000)
