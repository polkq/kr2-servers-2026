# -*- coding: utf-8 -*-
"""Pydantic-модели для контрольной работы."""

import re
from typing import Optional

from pydantic import BaseModel, EmailStr, Field, field_validator


# --- Задание 3.1 ---
class UserCreate(BaseModel):
    """Модель данных пользователя для создания (POST /create_user)."""

    name: str
    email: EmailStr
    age: Optional[int] = Field(default=None, gt=0, description="Положительное целое число")
    is_subscribed: Optional[bool] = None


# --- Задание 5.5 ---
# Регулярка для формата Accept-Language (например: en-US,en;q=0.9,es;q=0.8)
ACCEPT_LANGUAGE_PATTERN = re.compile(
    r"^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(\s*,\s*[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})?(\s*;\s*q\s*=\s*(1(\.0{1,3})?|0(\.[0-9]{1,3})?))?)*$"
)


class CommonHeaders(BaseModel):
    """Модель общих заголовков для переиспользования в маршрутах."""

    user_agent: str = Field(alias="User-Agent", description="User-Agent запроса")
    accept_language: str = Field(alias="Accept-Language", description="Accept-Language запроса")

    model_config = {"populate_by_name": True}

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Accept-Language не может быть пустым")
        if not ACCEPT_LANGUAGE_PATTERN.match(v.strip()):
            raise ValueError("Неверный формат заголовка Accept-Language")
        return v.strip()


# --- Задание 5.1 / 5.2 / 5.3: данные для логина ---
class LoginData(BaseModel):
    """Тело запроса для /login."""

    username: str
    password: str
