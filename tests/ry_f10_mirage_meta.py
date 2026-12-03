"""ropeyard-10 · ry_f10_mirage_meta（失败测乙）

盯点：纱锭配组页不得把「已锁定」映成「可改假绿」。
  - API 客户端必须有 yarnPatch 写口（PATCH /api/yarn/lots/{id}）；
  - 配组页的纤维/纤度编辑控件必须以 l.locked 为唯一禁用闸门，锁定行
    显示锁定戳与只读标记，不得用绿色 ok 标签伪装成可改；
  - 置灰只是表现，后端 400 才是闸门（本文件同时打 API 对账）；
  - 手册页必须承载「配组锁定：锁定后禁止改纤维与纤度」条款，账实相符。

本文件在修复前对基准代码应红灯（无 yarnPatch / 无锁定禁用绑定 / 手册缺条款）。
"""
from __future__ import annotations

import os
import re
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
YARN_DESK = ROOT / "frontend" / "js" / "views" / "yarn_desk.js"
API_JS = ROOT / "frontend" / "js" / "api.js"
HANDBOOK_JS = ROOT / "frontend" / "js" / "views" / "handbook.js"
CSS = ROOT / "frontend" / "css" / "app.css"

_fd, _db_name = tempfile.mkstemp(prefix="ry_f10_mirage_meta_", suffix=".db", dir="/tmp")
os.close(_fd)
DB_PATH = Path(_db_name)
os.environ["ROPEYARD_DB"] = str(DB_PATH)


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


def _login(client: TestClient) -> dict[str, str]:
    r = client.post("/api/login", json={"username": "foreman", "password": "rope-demo"})
    assert r.status_code == 200, r.text
    return {"X-Token": r.json()["token"]}


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s)


def test_api_client_exposes_yarn_patch_write_port():
    """前端 API 层必须接通正式 PATCH 写口（此前缺失，页面无改纤通道）。"""
    src = API_JS.read_text(encoding="utf-8")
    assert "yarnPatch" in src
    assert 'method:"PATCH"' in _norm(src) or "method: \"PATCH\"" in src or "PATCH" in src
    assert "/api/yarn/lots/${id}" in src or "/api/yarn/lots/" in src


def test_yarn_desk_meta_controls_disabled_by_lock_stamp():
    """配组页纤维/纤度控件必须 :disabled 绑定 l.locked，保存按钮同闸门。"""
    src = YARN_DESK.read_text(encoding="utf-8")
    norm = _norm(src)
    assert "yarnPatch" in src, "配组页未调用 yarnPatch 改纤写口"
    # 纤度 / 纤维编辑控件以锁定状态禁用
    assert ':disabled="l.locked"' in src or ":disabled='l.locked'" in src, "编辑控件未绑定锁定禁用"
    # 保存动作存在且按钮在锁定时禁用
    assert "saveMeta" in src or "saveLotMeta" in src, "缺少保存配组元数据的方法"
    assert re.search(r"@click=\"(saveMeta|saveLotMeta)\(l\)\"[^>]*:disabled=\"l\.locked\"", src, re.S) or (
        "saveMeta(l)" in src and ':disabled="l.locked"' in src
    )
    # 锁定戳必须在页面可见，与批档 locked_at 对齐
    assert "locked_at" in src, "配组页未展示锁定戳 locked_at"


def test_locked_row_is_not_fake_green_editable():
    """已锁定行不得再映射成绿色 ok 的「可改」假象；须有独立封存/只读样式。"""
    src = YARN_DESK.read_text(encoding="utf-8")
    # 旧的假绿映射 l.locked?'ok' 必须移除
    assert "l.locked?'ok'" not in src and "l.locked ? 'ok'" not in src, "锁定行仍挂绿色 ok 假绿标签"
    # 锁定态使用独立的 sealed/readonly 标记
    assert ("sealed" in src or "只读" in src), "锁定行缺少只读/封存标记"
    css = CSS.read_text(encoding="utf-8")
    assert ".tag.sealed" in css or ".tag.locked" in css, "CSS 缺少锁定封存标签样式"
    assert re.search(r"(input|select)[^{]*:disabled", css) or ":disabled" in css, "禁用控件缺少置灰样式"


def test_page_disable_is_backed_by_server_gate_not_style_only(client):
    """禁止只改置灰样式：同一 PATCH 写口对已锁定批必须由后端 400 拦截。"""
    h = _login(client)
    tag = uuid.uuid4().hex[:8]
    code = f"RY10-MIR-{tag}"
    r = client.post("/api/yarn/lots", headers=h,
                    json={"lot_code": code, "fiber": "PA6", "denier": 1111.0})
    lid = r.json()["item"]["id"]
    client.post("/api/yarn/spools", headers=h,
               json={"lot_id": lid, "spool_code": f"RY10-MIR-SP-{tag}", "residual_m": 900.0})
    assert client.post(f"/api/yarn/lots/{lid}/lock", headers=h).status_code == 200

    r = client.patch(f"/api/yarn/lots/{lid}", headers=h,
                     json={"fiber": "PP", "denier": 2222.0})
    assert r.status_code == 400
    assert "锁定" in r.json()["error"]
    lot = next(x for x in client.get("/api/yarn/lots", headers=h).json()["items"] if x["id"] == lid)
    assert lot["fiber"] == "PA6" and float(lot["denier"]) == 1111.0


def test_handbook_page_and_reference_carry_lock_clause(client):
    """手册页对照账实：手册条款 / reference 必须写明锁定后禁改纤维与纤度。"""
    h = _login(client)
    r = client.get("/api/reference", headers=h)
    assert r.status_code == 200, r.text
    data = r.json()["data"]
    handbook = data.get("handbook") or []
    clause = [s for s in handbook if "配组锁定" in str(s.get("title", "")) or "锁定" in str(s.get("title", ""))]
    assert clause, f"/api/reference 缺少配组锁定条款: {handbook}"
    body = clause[0].get("body", "")
    assert "锁定后禁止改纤维与纤度" in body or ("锁定后" in body and "纤度" in body and "纤维" in body)

    hb = HANDBOOK_JS.read_text(encoding="utf-8")
    assert "handbook" in hb and ("配组锁定" in hb or "ref.handbook" in hb or "handbook_sections" in hb), \
        "手册页未渲染手册条款"
