"""操作审计。"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any, Iterable

from backend.db import rows_dict


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ropeyard-10：锁定后改纤 / 改纤维被甲路原子闸门拦截时的统一动作名。
# 审计页与 tests/ry_f10_* 均按此动作对账，禁止只在业务报错里口头拒绝而不落账。
LOCK_META_DENIED_ACTION = "lock_meta_denied"


def write(conn: sqlite3.Connection, actor: str, action: str, entity: str, detail: str) -> None:
    conn.execute(
        "INSERT INTO audit_log(at,actor,action,entity,detail) VALUES(?,?,?,?,?)",
        (_now(), actor, action, entity, detail),
    )


def write_lock_meta_denied(
    conn: sqlite3.Connection,
    *,
    actor: str,
    lot_code: str,
    lot_id: int,
    changes: Iterable[tuple[str, Any, Any]],
    lock_stamp: str,
    reason: str,
) -> None:
    """记录一笔「锁定后改配组元数据」拒改审计。

    changes 为 (字段名, 攻击前正式值, 攻击企图值) 列表；锁定戳与旧值/企图值
    一并入详情，使审计页可与批档 locked_at / fiber / denier 账实对账。
    """
    parts = [f"lot={lot_id}", f"lock_stamp={lock_stamp or '-'}"]
    for field, old_value, attempt_value in changes:
        parts.append(f"{field}:old={old_value}@attempt={attempt_value}")
    parts.append(f"reason={reason}")
    write(
        conn,
        actor,
        LOCK_META_DENIED_ACTION,
        str(lot_code or f"lot:{lot_id}"),
        " | ".join(parts),
    )


def list_recent(conn: sqlite3.Connection, limit: int = 80) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return rows_dict(rows)


def search(conn: sqlite3.Connection, entity: str = "", action: str = "", limit: int = 100) -> list[dict]:
    sql = "SELECT * FROM audit_log WHERE 1=1"
    args: list = []
    if entity:
        sql += " AND entity LIKE ?"
        args.append(f"%{entity}%")
    if action:
        sql += " AND action LIKE ?"
        args.append(f"%{action}%")
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return rows_dict(conn.execute(sql, args).fetchall())
