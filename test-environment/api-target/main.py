from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

BASE = Path(__file__).parent

# FastAPI's automatic docs are off: the official inventory is the
# hand-written openapi.yaml, which intentionally leaves things out.
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


@app.get("/", response_class=HTMLResponse)
def index():
    return '<html><body><h1>Demo Shop</h1><script src="/static/app.js"></script></body></html>'


@app.get("/openapi.yaml", response_class=PlainTextResponse)
def spec():
    return (BASE / "openapi.yaml").read_text()


# ---------- Documented ----------
@app.get("/api/users")
def list_users():
    return [{"id": 1, "name": "alice"}, {"id": 2, "name": "bob"}]


@app.get("/api/users/{user_id}")
def get_user(user_id: int):
    return {"id": user_id, "name": "alice"}


@app.get("/api/orders")
def list_orders():
    return [{"id": 100, "user_id": 1, "total": 25.0}]


@app.post("/api/orders")
def create_order():
    return {"id": 101, "status": "created"}


@app.get("/api/products")
def list_products():
    return [{"id": 1, "name": "keyboard"}, {"id": 2, "name": "mouse"}]


# NOTE: /api/reports is documented in openapi.yaml but deliberately NOT implemented.

# ---------- Undocumented method on a documented path ----------
@app.delete("/api/users/{user_id}")
def delete_user(user_id: int):
    return {"deleted": user_id}


# ---------- Legacy and newer versions ----------
@app.get("/api/v1/users")
def users_v1():
    return [{"uid": 1, "username": "alice"}]


@app.get("/api/v1/orders")
def orders_v1():
    return [{"oid": 100, "uid": 1}]


@app.get("/api/v2/users")
def users_v2():
    return [{"id": 1, "name": "alice", "email": "alice@example.test"}]


# ---------- Shadow / internal ----------
@app.get("/api/internal/config")
def internal_config():
    return {"env": "test", "feature_flags": {"beta": True}}


@app.get("/api/internal/metrics")
def internal_metrics():
    return {"requests": 1234, "errors": 7}


@app.get("/api/admin/debug")
def admin_debug():
    # Exists, but needs authentication
    raise HTTPException(status_code=401, detail="Authentication required")


# ---------- Only referenced from JavaScript ----------
@app.get("/api/mobile/profile")
def mobile_profile():
    return {"id": 1, "theme": "dark"}


@app.get("/api/mobile/settings")
def mobile_settings():
    return {"notifications": True}


# NOTE: /api/promo/banner is referenced in app.js but deliberately NOT implemented.

# ---------- Benign undocumented ----------
@app.get("/health")
def health():
    return {"status": "ok"}