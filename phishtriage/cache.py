"""Cache local em SQLite com TTL para evitar estouro de rate limit em APIs gratuitas."""

import json
from pathlib import Path
import sqlite3
import time
from typing import Any


class ThreatIntelCache:
    """Armazena respostas de enriquecimento de IOCs em SQLite com expiracao por TTL."""

    def __init__(self, db_path: Path, ttl_seconds: int = 86400) -> None:
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ioc_cache (
                    provider TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (provider, ioc_type, ioc_value)
                )
                """
            )
            conn.commit()

    def get(self, provider: str, ioc_type: str, ioc_value: str) -> dict[str, Any] | None:
        """Retorna entrada em cache se ainda estiver dentro do TTL."""
        now = int(time.time())
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                """
                SELECT payload_json, created_at
                FROM ioc_cache
                WHERE provider = ? AND ioc_type = ? AND ioc_value = ?
                """,
                (provider, ioc_type, ioc_value),
            ).fetchone()

        if not row:
            return None

        payload_json, created_at = row
        if now - int(created_at) > self.ttl_seconds:
            return None

        return json.loads(payload_json)

    def set(self, provider: str, ioc_type: str, ioc_value: str, payload: dict[str, Any]) -> None:
        """Grava ou atualiza uma resposta de Threat Intel no cache."""
        now = int(time.time())
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO ioc_cache (provider, ioc_type, ioc_value, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(provider, ioc_type, ioc_value)
                DO UPDATE SET payload_json = excluded.payload_json, created_at = excluded.created_at
                """,
                (provider, ioc_type, ioc_value, json.dumps(payload), now),
            )
            conn.commit()
