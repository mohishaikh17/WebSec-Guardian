import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from netguard import TargetError, validate_target
from ratelimit import RateLimiter
from scanner import ScanError, scan_website

load_dotenv()

logger = logging.getLogger("websec")
app = FastAPI(title="WebSec Guardian")

SUPABASE_URL = (os.getenv("SUPABASE_URL") or "").rstrip("/")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY")

if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
    logger.warning(
        "SUPABASE_URL or SUPABASE_SERVICE_KEY is missing. "
        "Protected routes will fail until .env is configured."
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

RATE_LIMIT_DISABLED = os.environ.get("RATE_LIMIT_DISABLED") == "1"
SCAN_LIMIT = RateLimiter(max_calls=10, per_seconds=60)

MAX_PARALLEL_SCANS = 8
_scan_slots = threading.BoundedSemaphore(MAX_PARALLEL_SCANS)


def require_supabase_config():
    if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
        raise HTTPException(
            status_code=500,
            detail="Supabase server configuration is missing."
        )


def supabase_url(path: str) -> str:
    require_supabase_config()
    return f"{SUPABASE_URL}{path}"


def supabase_headers() -> dict:
    require_supabase_config()
    return {
        "apikey": SUPABASE_SERVICE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
        "Content-Type": "application/json",
    }


def supabase_request(method: str, path: str, *, expected_statuses=(200, 201, 204), **kwargs):
    kwargs.setdefault("timeout", 10)
    kwargs.setdefault("headers", supabase_headers())

    try:
        response = requests.request(method, supabase_url(path), **kwargs)
    except requests.RequestException:
        logger.exception("Supabase request failed")
        raise HTTPException(
            status_code=502,
            detail="Could not contact the database service."
        )

    if response.status_code not in expected_statuses:
        logger.error(
            "Supabase returned HTTP %s: %s",
            response.status_code,
            response.text[:500]
        )
        raise HTTPException(
            status_code=502,
            detail="Database request failed."
        )

    return response


def enforce(limiter: RateLimiter, key: str):
    if RATE_LIMIT_DISABLED:
        return

    wait = limiter.hit(key)
    if wait:
        raise HTTPException(
            status_code=429,
            detail=f"Too many requests. Wait {wait}s"
        )


def get_current_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization:
        raise HTTPException(status_code=401, detail="Unauthorized")

    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Unauthorized")

    require_supabase_config()

    try:
        response = requests.get(
            supabase_url("/auth/v1/user"),
            headers={
                "Authorization": f"Bearer {token}",
                "apikey": SUPABASE_SERVICE_KEY,
            },
            timeout=10,
        )
    except requests.RequestException:
        logger.exception("Supabase authentication request failed")
        raise HTTPException(
            status_code=502,
            detail="Authentication service unavailable."
        )

    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid token")

    try:
        auth_user = response.json()
        user_id = auth_user["id"]
        auth_email = auth_user.get("email") or ""
    except (ValueError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid token")

    encoded_user_id = quote(user_id, safe="")

    profile_response = supabase_request(
        "GET",
        "/rest/v1/profiles"
        f"?select=id,email,username,role"
        f"&id=eq.{encoded_user_id}"
        "&limit=1",
    )

    try:
        profiles = profile_response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid profile response from database."
        )

    if not profiles:
        return {
            "id": user_id,
            "email": auth_email,
            "username": auth_email,
            "role": "user",
        }

    profile = profiles[0]

    return {
        "id": user_id,
        "email": profile.get("email") or auth_email,
        "username": profile.get("username") or auth_email,
        "role": profile.get("role") or "user",
    }


def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required."
        )
    return user


@app.get("/")
def home():
    return {"message": "WebSec Guardian Running (Supabase Mode)"}


@app.get("/me")
def me(user: dict = Depends(get_current_user)):
    return {
        "id": user["id"],
        "email": user["email"],
        "username": user["username"],
        "role": user["role"],
    }


@app.get("/scan")
def scan(
    url: str = Query(..., max_length=2048),
    user: dict = Depends(get_current_user),
):
    enforce(SCAN_LIMIT, str(user["id"]))

    try:
        target = validate_target(url)
    except TargetError as error:
        raise HTTPException(
            status_code=error.status_code,
            detail=error.message
        )

    if not _scan_slots.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="Scanner busy. Try again."
        )

    try:
        result = scan_website(target)
    except ScanError as error:
        raise HTTPException(
            status_code=502,
            detail=str(error)
        )
    except Exception:
        logger.exception("Unexpected scan failure for %s", target)
        raise HTTPException(
            status_code=502,
            detail="Scan failed."
        )
    finally:
        _scan_slots.release()

    final_result = {
        **result,
        "url": target,
        "id": uuid.uuid4().hex,
        "user": user["username"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }

    scan_row = {
        "id": final_result["id"],
        "user_id": user["id"],
        "url": final_result["url"],
        "final_url": final_result.get("final_url"),
        "score": final_result.get("score"),
        "risk_level": final_result.get("risk_level"),
        "result_json": final_result,
        "scanned_at": final_result["scanned_at"],
    }

    supabase_request(
        "POST",
        "/rest/v1/scans",
        expected_statuses=(201, 204),
        headers={
            **supabase_headers(),
            "Prefer": "return=minimal",
        },
        json=scan_row,
    )

    return final_result


@app.get("/history")
def get_history(user: dict = Depends(get_current_user)):
    encoded_user_id = quote(user["id"], safe="")

    response = supabase_request(
        "GET",
        "/rest/v1/scans"
        "?select=result_json"
        f"&user_id=eq.{encoded_user_id}"
        "&order=scanned_at.desc"
        "&limit=200",
    )

    try:
        rows = response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid history response from database."
        )

    return [
        row["result_json"]
        for row in rows
        if isinstance(row, dict)
        and row.get("result_json") is not None
    ]


@app.get("/admin/users")
def admin_users(admin: dict = Depends(require_admin)):
    response = supabase_request(
        "GET",
        "/rest/v1/profiles"
        "?select=id,email,username,role,created_at"
        "&order=created_at.desc"
        "&limit=500",
    )

    try:
        return response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid users response from database."
        )


@app.get("/admin/scans")
def admin_scans(admin: dict = Depends(require_admin)):
    scans_response = supabase_request(
        "GET",
        "/rest/v1/scans"
        "?select=id,user_id,url,final_url,score,risk_level,scanned_at"
        "&order=scanned_at.desc"
        "&limit=500",
    )

    try:
        scans = scans_response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid scans response from database."
        )

    profiles_response = supabase_request(
        "GET",
        "/rest/v1/profiles"
        "?select=id,email,username"
        "&limit=500",
    )

    try:
        profiles = profiles_response.json()
    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="Invalid profiles response from database."
        )

    profile_by_id = {
        profile.get("id"): profile
        for profile in profiles
        if profile.get("id")
    }

    activity = []

    for scan_record in scans:
        user_id = scan_record.get("user_id")
        profile = profile_by_id.get(user_id, {})

        activity.append({
            "id": scan_record.get("id"),
            "user_id": user_id,
            "email": profile.get("email", "Unknown"),
            "username": profile.get("username", "Unknown"),
            "url": scan_record.get("url"),
            "final_url": scan_record.get("final_url"),
            "score": scan_record.get("score"),
            "risk_level": scan_record.get("risk_level"),
            "scanned_at": scan_record.get("scanned_at"),
        })

    return activity