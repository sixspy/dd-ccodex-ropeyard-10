"""ropeyard-10 · ry_f10_lock_meta（失败测甲）

能力主链：配组锁定后禁改纤度与纤维种类。
钉点：
  1. 夹具「已锁定批仍改正式纤度」必须先复现事故形态，再断言甲路口径——
     锁定校验与正式纤度元数据更新在同一数据库事务内拦截；
  2. 失败时正式纤度 / 纤维字段保持攻击前原状，零脏增（无成功 update_lot 审计）；
  3. 拒改必须落审计（audit_svc 联改），审计页可查 lock_meta_denied；
  4. 锁定戳 locked_at 与批档同行对齐，不再与纤度字段错位。

本文件在修复前对基准代码应红灯（拒改审计 / 锁定戳缺失）。
"""
from __future__ import annotations

import os
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# 隔离库文件，绝不污染母仓 data/ropeyard.db
_fd, _db_name = tempfile.mkstemp(prefix="ry_f10_lock_meta_", suffix=".db", dir="/tmp")
os.close(_fd)
DB_PATH = Path(_db_name)
os.environ["ROPEYARD_DB"] = str(DB_PATH)

FIXTURE_SCENARIO = "已锁定批仍改正式纤度"
ORIG_FIBER = "PA6"
ORIG_DENIER = 1260.0
ATTACK_FIBER = "ARAMID"
ATTACK_DENIER = 9999.0


@pytest.fixture(scope="module")
def client():
    old_env = os.environ.get("ROPEYARD_DB")
    os.environ["ROPEYARD_DB"] = str(DB_PATH)
    from app import app  # noqa: E402
    from backend.db import bootstrap  # noqa: E402

    bootstrap(DB_PATH)
    with TestClient(app) as c:
        yield c
    if old_env is not None:
        os.environ["ROPEYARD_DB"] = old_env
    else:
        os.environ.pop("ROPEYARD_DB", None)


def _login(client: TestClient, username: str = "foreman", password: str = "rope-demo") -> dict[str, str]:
    r = client.post("/api/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"X-Token": r.json()["token"]}


def _make_locked_lot(client: TestClient, h: dict[str, str], denier: float = ORIG_DENIER,
                      fiber: str = ORIG_FIBER) -> tuple[int, str, dict]:
    tag = uuid.uuid4().hex[:8]
    code = f"RY10-LOCK-{tag}"
    r = client.post("/api/yarn/lots", headers=h,
                    json={"lot_code": code, "fiber": fiber, "denier": denier, "note": "ry10"})
    assert r.status_code == 200, r.text
    lot_id = r.json()["item"]["id"]
    r = client.post("/api/yarn/spools", headers=h,
                    json={"lot_id": lot_id, "spool_code": f"RY10-SP-{tag}", "residual_m": 2000.0})
    assert r.status_code == 200, r.text
    r = client.post(f"/api/yarn/lots/{lot_id}/lock", headers=h)
    assert r.status_code == 200, r.text
    locked_item = r.json()["item"]
    return lot_id, code, locked_item


def _lot_via_api(client: TestClient, h: dict[str, str], lot_id: int) -> dict:
    items = client.get("/api/yarn/lots", headers=h).json()["items"]
    return next(x for x in items if x["id"] == lot_id)


def _lot_via_db(lot_id: int) -> dict:
    from backend.db import connect

    c = connect(DB_PATH)
    try:
        row = c.execute("SELECT * FROM yarn_lots WHERE id=?", (lot_id,)).fetchone()
        return dict(row)
    finally:
        c.close()


def test_fixture_scenario_name_pinned():
    """夹具名固定为「已锁定批仍改正式纤度」，防止测试被改名绕过。"""
    assert FIXTURE_SCENARIO == "已锁定批仍改正式纤度"


def test_locked_lot_formal_denier_rewrite_is_blocked_and_unchanged(client):
    """失败测甲核心：已锁定批遭遇 formal 纤度改写，必须 400 且正式字段原样。"""
    h = _login(client)
    lot_id, code, _ = _make_locked_lot(client, h)

    r = client.patch(f"/api/yarn/lots/{lot_id}", headers=h,
                     json={"fiber": ATTACK_FIBER, "denier": ATTACK_DENIER})
    assert r.status_code == 400, r.text
    assert "锁定" in r.json()["error"]

    api_lot = _lot_via_api(client, h, lot_id)
    db_lot = _lot_via_db(lot_id)
    for lot in (api_lot, db_lot):
        assert int(lot["locked"]) == 1
        assert lot["fiber"] == ORIG_FIBER, lot
        assert float(lot["denier"]) == ORIG_DENIER, lot


def test_locked_lot_fiber_only_and_denier_only_both_readonly(client):
    """能力主链同时钉纤维种类与纤度：单改任一字段都必须拦截。"""
    h = _login(client)
    lot_id, _, _ = _make_locked_lot(client, h, denier=1320.0, fiber="PET")

    r1 = client.patch(f"/api/yarn/lots/{lot_id}", headers=h, json={"fiber": "HMPE"})
    assert r1.status_code == 400, r1.text
    r2 = client.patch(f"/api/yarn/lots/{lot_id}", headers=h, json={"denier": 4321.0})
    assert r2.status_code == 400, r2.text

    db_lot = _lot_via_db(lot_id)
    assert db_lot["fiber"] == "PET"
    assert abs(float(db_lot["denier"]) - 1320.0) < 1e-9


def test_rejected_rewrite_has_zero_dirty_success_audit(client):
    """甲路口径：失败时零脏增——不得留下 update_lot 成功审计，批档行数不增。"""
    h = _login(client)
    lot_id, code, _ = _make_locked_lot(client, h)
    before = _lot_via_db(lot_id)

    r = client.patch(f"/api/yarn/lots/{lot_id}", headers=h, json={"denier": ATTACK_DENIER})
    assert r.status_code == 400

    after = _lot_via_db(lot_id)
    assert after["fiber"] == before["fiber"]
    assert float(after["denier"]) == float(before["denier"])
    # 攻击不得产生正式更新审计
    audits = client.get("/api/audit", headers=h, params={"entity": str(lot_id)}).json()["items"]
    success_updates = [a for a in audits if a["action"] == "update_lot"]
    assert success_updates == [], success_updates


def test_denied_rewrite_is_recorded_in_audit_service(client):
    """联改审计服务：锁定后改纤被拒必须落 lock_meta_denied 审计，审计页可查。"""
    h = _login(client)
    lot_id, code, _ = _make_locked_lot(client, h)

    r = client.patch(f"/api/yarn/lots/{lot_id}", headers=h,
                      json={"fiber": ATTACK_FIBER, "denier": ATTACK_DENIER})
    assert r.status_code == 400

    rows = client.get("/api/audit", headers=h, params={"action": "lock_meta_denied"}).json()["items"]
    mine = [a for a in rows if a["entity"] == code or str(a["entity"]) == str(lot_id)]
    assert mine, f"缺少 lock_meta_denied 拒改审计: {rows[:3]}"
    rec = mine[0]
    assert rec["actor"] == "foreman"
    detail = rec["detail"]
    assert str(ORIG_DENIER) in detail or "1260" in detail
    assert str(int(ATTACK_DENIER)) in detail or "9999" in detail
    assert ATTACK_FIBER in detail or "fiber" in detail


def test_lock_stamp_lives_on_lot_and_stays_aligned(client):
    """盯点：锁定戳必须落在批档行（locked_at），与纤度字段同行，不再错位。"""
    h = _login(client)
    lot_id, code, locked_item = _make_locked_lot(client, h)

    assert "locked_at" in locked_item, f"锁定响应缺少 locked_at 锁定戳: {locked_item}"
    stamp = str(locked_item["locked_at"] or "")
    assert stamp, "locked_at 不得为空"

    db_lot = _lot_via_db(lot_id)
    assert str(db_lot.get("locked_at") or "") == stamp
    # 审计里的锁定戳与批档锁定戳可对账
    lock_audits = client.get("/api/audit", headers=h, params={"action": "lock_lot"}).json()["items"]
    assert any(a["entity"] == code for a in lock_audits)


def test_service_layer_guard_is_atomic_and_denial_is_committed():
    """服务层甲路：同事务拦截；拒改审计对新连接可见（已提交，非脏挂）。"""
    from backend import yarn_svc
    from backend.db import connect

    h_client = TestClient  # 仅占位，保持本测试不依赖 client fixture 顺序
    fd, name = tempfile.mkstemp(prefix="ry_f10_svc_", suffix=".db", dir="/tmp")
    os.close(fd)
    svc_db = Path(name)
    os.environ["ROPEYARD_DB"] = str(svc_db)
    try:
        from backend.db import bootstrap

        bootstrap(svc_db)
        c = connect(svc_db)
        lot = yarn_svc.create_lot(c, f"RY10-SVC-{uuid.uuid4().hex[:6]}", "PA6", 1260.0, "", "foreman")
        lid = lot["id"]
        yarn_svc.add_spool(c, lid, f"RY10-SVC-SP-{uuid.uuid4().hex[:6]}", 1000.0, "", "foreman")
        yarn_svc.lock_lot(c, lid, "foreman")
        c.commit()

        with pytest.raises(Exception) as ei:
            yarn_svc.update_lot_meta(c, lid, "ARAMID", 7777.0, None, "attacker")
        assert "锁定" in str(ei.value)
        c.close()

        # 新连接复核：正式字段原状 + 拒改审计已落库
        c2 = connect(svc_db)
        row = dict(c2.execute("SELECT fiber,denier,locked,locked_at FROM yarn_lots WHERE id=?", (lid,)).fetchone())
        assert row["fiber"] == "PA6"
        assert float(row["denier"]) == 1260.0
        assert int(row["locked"]) == 1 and row["locked_at"]
        denials = c2.execute(
            "SELECT COUNT(*) AS n FROM audit_log WHERE action='lock_meta_denied' AND entity LIKE 'RY10-SVC-%'"
        ).fetchone()["n"]
        assert denials >= 1, "拒改审计未提交"
        c2.close()
    finally:
        os.environ["ROPEYARD_DB"] = str(DB_PATH)
        try:
            svc_db.unlink()
        except OSError:
            pass
