"""纱锭配组：批、锭、锁定。

ropeyard-10 甲路口径（唯一口径，不混用影子改单）：
  锁定校验与正式纤度/纤维元数据更新必须在同一数据库事务内完成；
  已锁定批的改纤请求在事务内复核 locked 戳后整笔拦截、回滚守卫事务，
  正式 fiber/denier 保持攻击前原状、零脏增；拒改另落 lock_meta_denied 审计。
  每批一把进程内串行锁与 SQLite BEGIN IMMEDIATE / 条件更新 / 库级触发器
  共同关闭「锁定翻转 vs 改纤」的 TOCTOU 争用窗口。
"""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

from backend import audit_svc, locks_svc
from backend.db import row_dict, rows_dict
from backend.rules import RuleError, assert_lot_unlocked_for_edit


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# 每纱锭批一把进程内串行令牌：锁定翻转与元数据改写在同进程内不交叉临界区。
_lot_locks_guard = threading.Lock()
_lot_locks: dict[int, threading.Lock] = {}


def _lot_thread_lock(lot_id: int) -> threading.Lock:
    with _lot_locks_guard:
        lock = _lot_locks.get(lot_id)
        if lock is None:
            lock = threading.Lock()
            _lot_locks[lot_id] = lock
        return lock


def _begin_immediate(conn: sqlite3.Connection) -> bool:
    """连接空闲时开启 IMMEDIATE 写事务；返回事务是否由本函数开启。

    直连服务层的调用方可能已在同一连接上持有未提交事务（如先建批再加锭），
    此时复用外层事务，避免 "cannot start a transaction within a transaction"。
    """
    if bool(getattr(conn, "in_transaction", False)):
        return False
    conn.execute("BEGIN IMMEDIATE")
    return True


def _deny_locked_meta(
    conn: sqlite3.Connection,
    lot: dict[str, Any],
    fiber_attempt: str | None,
    denier_attempt: float | None,
    actor: str,
    reason: str,
    owns_tx: bool,
) -> None:
    """拦截已锁定改纤：守卫事务内尚未执行任何正式 UPDATE，字段必然原状。

    owns_tx=True（HTTP 写口常态）：回滚守卫事务后把拒改审计独立提交，
    保证 400 返回前审计对审计页/新连接可见、零脏挂。
    owns_tx=False（调用方持有外层事务）：审计随外层事务，由调用方提交。
    """
    if owns_tx:
        conn.rollback()
    audit_svc.write_lock_meta_denied(
        conn,
        actor=actor,
        lot_code=lot["lot_code"],
        lot_id=int(lot["id"]),
        changes=[
            ("fiber", lot["fiber"], fiber_attempt if fiber_attempt is not None else lot["fiber"]),
            ("denier", lot["denier"], denier_attempt if denier_attempt is not None else lot["denier"]),
        ],
        lock_stamp=str(lot.get("locked_at") or lot.get("created_at") or ""),
        reason=reason,
    )
    if owns_tx:
        conn.commit()


def list_lots(conn: sqlite3.Connection) -> list[dict]:
    return rows_dict(
        conn.execute("SELECT * FROM yarn_lots ORDER BY id DESC").fetchall()
    )


def get_lot(conn: sqlite3.Connection, lot_id: int) -> dict | None:
    return row_dict(conn.execute("SELECT * FROM yarn_lots WHERE id=?", (lot_id,)).fetchone())


def list_spools(conn: sqlite3.Connection, lot_id: int | None = None) -> list[dict]:
    if lot_id is None:
        return rows_dict(conn.execute("SELECT * FROM yarn_spools ORDER BY id").fetchall())
    return rows_dict(
        conn.execute("SELECT * FROM yarn_spools WHERE lot_id=? ORDER BY id", (lot_id,)).fetchall()
    )


def create_lot(
    conn: sqlite3.Connection,
    lot_code: str,
    fiber: str,
    denier: float,
    note: str,
    actor: str,
) -> dict:
    if not lot_code.strip():
        raise RuleError("批号不能为空")
    if denier <= 0:
        raise RuleError("纤度必须大于零")
    try:
        conn.execute(
            "INSERT INTO yarn_lots(lot_code,fiber,denier,locked,note,created_at) VALUES(?,?,?,?,?,?)",
            (lot_code.strip(), fiber.strip(), float(denier), 0, note or "", _now()),
        )
    except sqlite3.IntegrityError as e:
        raise RuleError("批号已存在") from e
    lot = get_lot(conn, conn.execute("SELECT last_insert_rowid() AS i").fetchone()["i"])
    audit_svc.write(conn, actor, "创建_lot", lot_code, f"fiber={fiber} denier={denier}")
    return lot  # type: ignore[return-value]


def update_lot_meta(
    conn: sqlite3.Connection,
    lot_id: int,
    fiber: str | None,
    denier: float | None,
    note: str | None,
    actor: str,
) -> dict:
    lot = get_lot(conn, lot_id)
    if not lot:
        raise RuleError("纱锭批不存在")
    fiber_v = fiber if fiber is not None else lot["fiber"]  # type: ignore[index]
    denier_v = float(denier) if denier is not None else float(lot["denier"])  # type: ignore[index]
    note_v = note if note is not None else lot["note"]  # type: ignore[index]
    if denier_v <= 0:
        raise RuleError("纤度必须大于零")

    lot_lock = _lot_thread_lock(lot_id)
    with lot_lock:
        owns_tx = False
        try:
            # 甲路：先取数据库写锁，使「锁定校验 + 正式更新」成为同一原子事务，
            # 与 lock_lot 的翻转事务互斥，消除读旧戳后写穿透的 TOCTOU 窗口。
            owns_tx = _begin_immediate(conn)
            cur_row = row_dict(
                conn.execute("SELECT * FROM yarn_lots WHERE id=?", (lot_id,)).fetchone()
            )
            if not cur_row:
                if owns_tx:
                    conn.rollback()
                raise RuleError("纱锭批不存在")
            stamp = str(cur_row.get("locked_at") or cur_row.get("created_at") or "")
            if int(cur_row["locked"] or 0):
                # 已锁定：整笔拦截。正式 UPDATE 尚未执行，字段保持攻击前原状；
                # 拒改审计落账后抛业务拒绝（端点映射 400）。
                _deny_locked_meta(
                    conn,
                    cur_row,
                    fiber if fiber is not None else None,
                    denier if denier is not None else None,
                    actor,
                    f"配组已锁定（锁定戳 {stamp}），纤度与纤维种类只读",
                    owns_tx,
                )
                raise RuleError(
                    f"纱锭批已锁定，禁止改纤度与纤维种类（锁定戳 {stamp}）"
                )
            # 同事务内的条件更新二次闸门：仅当仍未锁定才落正式元数据。
            rc = conn.execute(
                "UPDATE yarn_lots SET fiber=?, denier=?, note=? "
                "WHERE id=? AND locked=0",
                (fiber_v, denier_v, note_v, lot_id),
            )
            if rc.rowcount != 1:
                _deny_locked_meta(
                    conn,
                    cur_row,
                    fiber if fiber is not None else None,
                    denier if denier is not None else None,
                    actor,
                    "锁定翻转争用，原子闸门拦截改纤",
                    owns_tx,
                )
                raise RuleError("纱锭批锁定状态争用，改纤已被原子事务拦截")
            audit_svc.write(conn, actor, "update_lot", str(lot_id), f"{fiber_v}/{denier_v}")
            # owns_tx=True 时事务由 API 端点统一 commit（与其余写口约定一致）；
            # owns_tx=False 时由外层调用方提交。
            return get_lot(conn, lot_id)  # type: ignore[return-value]
        except RuleError:
            raise
        except sqlite3.Error as e:
            # 库级触发器 / 约束兜底：语句失败即回滚本守卫事务，正式字段零脏增
            if owns_tx:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise RuleError("配组元数据更新失败，事务已拦截回滚：%s" % e) from e


def lock_lot(conn: sqlite3.Connection, lot_id: int, actor: str) -> dict:
    lot = get_lot(conn, lot_id)
    if not lot:
        raise RuleError("纱锭批不存在")
    if int(lot["locked"]):
        return lot
    # 前置只读校验，避免在写事务里留下未决事务
    spools = list_spools(conn, lot_id)
    if len(spools) < 1:
        raise RuleError("无纱锭不可锁定")

    lot_lock = _lot_thread_lock(lot_id)
    with lot_lock:
        fresh = get_lot(conn, lot_id)
        if fresh and int(fresh["locked"]):
            return fresh
        stamp = _now()
        key = locks_svc.lot_lock_key(lot_id)
        owns_tx = False
        try:
            # 与 update_lot_meta 的 IMMEDIATE 事务互斥：锁定翻转与改纤
            # 临界区在数据库写锁层面串行，杜绝两边都读到旧戳的交错。
            owns_tx = _begin_immediate(conn)
            cur = conn.execute(
                "UPDATE yarn_lots SET locked=1, locked_at=? "
                "WHERE id=? AND locked=0",
                (stamp, lot_id),
            )
            if cur.rowcount != 1:
                if owns_tx:
                    conn.rollback()
                return get_lot(conn, lot_id)  # type: ignore[return-value]
            locks_svc.acquire(conn, key, actor, "锁定配组")
            try:
                audit_svc.write(
                    conn, actor, "lock_lot", lot["lot_code"],
                    f"spools={len(spools)} stamp={stamp}",
                )
            finally:
                locks_svc.release(conn, key, actor)
            # owns_tx=True 时事务由 API 端点统一 commit；locked_at 与 locked 同事务落档。
            return get_lot(conn, lot_id)  # type: ignore[return-value]
        except RuleError:
            if owns_tx:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise
        except sqlite3.Error as e:
            if owns_tx:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    pass
            raise RuleError("锁定事务失败已回滚：%s" % e) from e


def add_spool(
    conn: sqlite3.Connection,
    lot_id: int,
    spool_code: str,
    residual_m: float,
    rack_bay: str,
    actor: str,
) -> dict:
    lot = get_lot(conn, lot_id)
    assert_lot_unlocked_for_edit(lot)
    if residual_m <= 0:
        raise RuleError("余长必须大于零")
    try:
        conn.execute(
            "INSERT INTO yarn_spools(lot_id,spool_code,residual_m,status,rack_bay,updated_at) VALUES(?,?,?,?,?,?)",
            (lot_id, spool_code.strip(), float(residual_m), "在架", rack_bay or "", _now()),
        )
    except sqlite3.IntegrityError as e:
        raise RuleError("纱锭号已存在") from e
    sid = conn.execute("SELECT last_insert_rowid() AS i").fetchone()["i"]
    audit_svc.write(conn, actor, "add_spool", spool_code, f"lot={lot_id}")
    return row_dict(conn.execute("SELECT * FROM yarn_spools WHERE id=?", (sid,)).fetchone())  # type: ignore[return-value]


def consume_spool_meters(conn: sqlite3.Connection, spool_id: int, meters: float) -> dict:
    row = row_dict(conn.execute("SELECT * FROM yarn_spools WHERE id=?", (spool_id,)).fetchone())
    if not row:
        raise RuleError("纱锭不存在")
    left = float(row["residual_m"]) - float(meters)
    if left < -1e-9:
        raise RuleError("纱锭余长不足")
    status = "用尽" if left <= 0.01 else "在用"
    conn.execute(
        "UPDATE yarn_spools SET residual_m=?, status=?, updated_at=? WHERE id=?",
        (max(0.0, left), status, _now(), spool_id),
    )
    return row_dict(conn.execute("SELECT * FROM yarn_spools WHERE id=?", (spool_id,)).fetchone())  # type: ignore[return-value]


def lot_summary(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    lots = list_lots(conn)
    out = []
    for lot in lots:
        spools = list_spools(conn, lot["id"])
        out.append(
            {
                **lot,
                "spool_count": len(spools),
                "total_residual_m": round(sum(float(s["residual_m"]) for s in spools), 2),
            }
        )
    return out
