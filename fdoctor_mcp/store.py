"""Хранилище device id и токенов на примонтированном volume.

Раскладка:
    <root>/users/<sha256(card)[:16]>.json
        {"card_number": "...", "device": "<uuid>", "access_token": "...",
         "pid": 123, "issued_at": 1699999999, "updated_at": 1699999999}

Пароль не хранится: он приходит в заголовках при каждом запросе.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any


def _key(card_number: str) -> str:
    return hashlib.sha256(card_number.strip().encode()).hexdigest()[:16]


class Store:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.users_dir = self.root / "users"
        self.users_dir.mkdir(parents=True, exist_ok=True)
        self._salt = self._load_salt()

    def _load_salt(self) -> bytes:
        """Соль для отпечатка пароля (создаётся один раз на volume)."""
        path = self.root / "server.key"
        try:
            data = path.read_bytes()
            if len(data) >= 32:
                return data
        except FileNotFoundError:
            pass
        data = secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return data

    def password_fp(self, password: str) -> str:
        return hmac.new(self._salt, password.encode(), hashlib.sha256).hexdigest()

    def password_ok(self, card_number: str, password: str) -> bool:
        stored = self._read(card_number).get("pwd_fp")
        return bool(stored) and hmac.compare_digest(stored, self.password_fp(password))

    # ------------------------------------------------------------- files

    def _path(self, card_number: str) -> Path:
        return self.users_dir / f"{_key(card_number)}.json"

    def _read(self, card_number: str) -> dict[str, Any]:
        path = self._path(card_number)
        try:
            data = json.loads(path.read_text())
        except (FileNotFoundError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _write(self, card_number: str, data: dict[str, Any]) -> None:
        path = self._path(card_number)
        data["updated_at"] = int(time.time())
        fd, tmp = tempfile.mkstemp(dir=self.users_dir, prefix=".tmp-")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ------------------------------------------------------------- api

    def device_id(self, card_number: str) -> str:
        """UUID установки: генерируется один раз на карту и переиспользуется."""
        data = self._read(card_number)
        device = data.get("device")
        if not device:
            device = str(uuid.uuid4())
            data.setdefault("card_number", card_number)
            data["device"] = device
            self._write(card_number, data)
        return device

    def token(self, card_number: str) -> dict[str, Any] | None:
        data = self._read(card_number)
        if data.get("access_token"):
            return data
        return None

    def save_token(
        self,
        card_number: str,
        token: str,
        pid: str | int | None,
        password: str | None = None,
    ) -> dict[str, Any]:
        data = self._read(card_number)
        data.setdefault("card_number", card_number)
        data["access_token"] = token
        data["pid"] = pid
        data["issued_at"] = int(time.time())
        if password is not None:
            data["pwd_fp"] = self.password_fp(password)
        self._write(card_number, data)
        return data

    def clear_token(self, card_number: str) -> None:
        data = self._read(card_number)
        if not data:
            return
        data.pop("access_token", None)
        data.pop("pid", None)
        data.pop("issued_at", None)
        self._write(card_number, data)
