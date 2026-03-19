# -*- coding: utf-8 -*-
"""
FastAPI-приложение. Контрольная работа №2.
Задания 3.1, 3.2, 5.1–5.5.
"""

import time
import uuid
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from itsdangerous import BadSignature, Signer

from models import CommonHeaders, LoginData, UserCreate

app = FastAPI(title="Контрольная работа №2")

# --- Задание 3.2: данные продуктов ---
SAMPLE_PRODUCTS = [
    {"product_id": 123, "name": "Smartphone", "category": "Electronics", "price": 599.99},
    {"product_id": 456, "name": "Phone Case", "category": "Accessories", "price": 19.99},
    {"product_id": 789, "name": "Iphone", "category": "Electronics", "price": 1299.99},
    {"product_id": 101, "name": "Headphones", "category": "Accessories", "price": 99.99},
    {"product_id": 202, "name": "Smartwatch", "category": "Electronics", "price": 299.99},
]

# --- Задания 5.1–5.3: аутентификация ---
SECRET_KEY = "super-secret-key-change-in-production"
VALID_USERNAME = "user123"
VALID_PASSWORD = "password123"
SESSION_MAX_AGE = 300  # 5 минут
SESSION_REFRESH_THRESHOLD = 180  # продлевать, если прошло >= 3 минут

signer = Signer(SECRET_KEY)


def _make_session_token(user_id: str) -> str:
    """Формирует session_token: user_id.timestamp.signature (задание 5.3)."""
    timestamp = int(time.time())
    payload = f"{user_id}.{timestamp}"
    signed = signer.sign(payload)
    return signed.decode("utf-8") if isinstance(signed, bytes) else signed


def _verify_session_token(token: str) -> tuple[str, int] | None:
    """
    Проверяет подпись и возвращает (user_id, timestamp) или None.
    """
    try:
        payload = signer.unsign(token)
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8")
        parts = payload.rsplit(".", 1)
        if len(parts) != 2:
            return None
        user_id, ts_str = parts
        ts = int(ts_str)
        return (user_id, ts)
    except (BadSignature, ValueError):
        return None


def _session_status(ts: int) -> str:
    """Возвращает: 'ok', 'refresh', 'expired'."""
    now = int(time.time())
    elapsed = now - ts
    if elapsed >= SESSION_MAX_AGE:
        return "expired"
    if elapsed >= SESSION_REFRESH_THRESHOLD:
        return "refresh"
    return "ok"


# ---------- Задание 3.1 ----------
@app.post("/create_user", response_model=dict[str, Any])
def create_user(user: UserCreate) -> dict[str, Any]:
    """Принимает данные пользователя и возвращает их в ответе."""
    return user.model_dump(exclude_none=False)


# ---------- Задание 3.2 ----------
@app.get("/product/{product_id}")
def get_product(product_id: int) -> dict[str, Any]:
    """Возвращает информацию о продукте по id."""
    for p in SAMPLE_PRODUCTS:
        if p["product_id"] == product_id:
            return p
    raise HTTPException(status_code=404, detail="Product not found")


@app.get("/products/search")
def search_products(
    keyword: str,
    category: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Поиск товаров по ключевому слову и опционально по категории."""
    keyword_lower = keyword.lower()
    result = [
        p
        for p in SAMPLE_PRODUCTS
        if keyword_lower in p["name"].lower()
        and (category is None or p["category"] == category)
    ]
    return result[:limit]


# ---------- Задания 5.1, 5.2, 5.3: логин и защищённые маршруты ----------
@app.post("/login")
def login(data: LoginData, response: Response) -> dict[str, str]:
    """Проверка учётных данных и установка cookie session_token (с подписью и временем)."""
    if data.username != VALID_USERNAME or data.password != VALID_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    user_id = str(uuid.uuid4())
    token = _make_session_token(user_id)
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        secure=False,
        max_age=SESSION_MAX_AGE,
        samesite="lax",
    )
    return {"message": "Login successful"}


@app.get("/user")
def get_user(request: Request, response: Response) -> dict[str, Any]:
    """Защищённый маршрут (задание 5.1). Требует cookie session_token."""
    token = request.cookies.get("session_token")
    if not token:
        response.status_code = 401
        return {"message": "Unauthorized"}
    parsed = _verify_session_token(token)
    if not parsed:
        response.status_code = 401
        return {"message": "Unauthorized"}
    user_id, ts = parsed
    status = _session_status(ts)
    if status == "expired":
        response.status_code = 401
        return {"message": "Session expired"}
    profile = {"user_id": user_id, "username": VALID_USERNAME, "message": "Profile data"}
    if status == "refresh":
        new_token = _make_session_token(user_id)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            secure=False,
            max_age=SESSION_MAX_AGE,
            samesite="lax",
        )
    return profile


@app.get("/profile")
def get_profile(request: Request, response: Response) -> dict[str, Any]:
    """Защищённый маршрут с подписанной сессией и скользящим сроком (5.2, 5.3)."""
    token = request.cookies.get("session_token")
    if not token:
        response.status_code = 401
        return {"message": "Unauthorized"}
    parsed = _verify_session_token(token)
    if not parsed:
        response.status_code = 401
        return {"message": "Invalid session"}
    user_id, ts = parsed
    status = _session_status(ts)
    if status == "expired":
        response.status_code = 401
        return {"message": "Session expired"}
    profile = {"user_id": user_id, "username": VALID_USERNAME, "message": "Profile data"}
    if status == "refresh":
        new_token = _make_session_token(user_id)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            secure=False,
            max_age=SESSION_MAX_AGE,
            samesite="lax",
        )
    return profile


# ---------- Задания 5.4 и 5.5: заголовки, CommonHeaders, /headers, /info ----------
def get_common_headers(request: Request) -> CommonHeaders:
    """Зависимость: извлекает и валидирует заголовки через модель CommonHeaders."""
    ua = request.headers.get("User-Agent")
    al = request.headers.get("Accept-Language")
    if not ua:
        raise HTTPException(status_code=400, detail="User-Agent header is required")
    if not al:
        raise HTTPException(status_code=400, detail="Accept-Language header is required")
    try:
        return CommonHeaders.model_validate({"User-Agent": ua, "Accept-Language": al})
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@app.get("/headers")
def get_headers(common_headers: CommonHeaders = Depends(get_common_headers)) -> dict[str, str]:
    """Возвращает User-Agent и Accept-Language из модели CommonHeaders."""
    return {
        "User-Agent": common_headers.user_agent,
        "Accept-Language": common_headers.accept_language,
    }


@app.get("/info")
def get_info(
    response: Response,
    common_headers: CommonHeaders = Depends(get_common_headers),
) -> dict[str, Any]:
    """Возвращает приветствие и заголовки; в ответ добавляется X-Server-Time."""
    from datetime import datetime, timezone

    response.headers["X-Server-Time"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": common_headers.user_agent,
            "Accept-Language": common_headers.accept_language,
        },
    }