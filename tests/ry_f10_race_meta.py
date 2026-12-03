"""ropeyard-10 · ry_f10_race_meta（争用失败测）

盯点：锁定改纤令牌争用——败方正式纤度值必须与攻击前一致。
  - locked_burst：每轮先锁定批，再并发双改纤请求（压迫 128 轮 > 110），
    所有改纤必须 400，正式 fiber/denier 逐轮等于攻击前原值，且每笔败方
    改纤都落 lock_meta_denied 审计（直接按压测库计数，不受审计 API limit 截断）；
  - flip：每轮对同一新批并发 锁定 vs 改纤 双请求。修复后争用不得打崩服务
    （无 5xx/重置），且凡被判负（400）的改纤都不得改动正式值（denied_drift=0）。
    「改纤原子事务先于锁定提交」是未锁时的合法线性化，单列诊断，不算脏账；
    基准代码的 TOCTOU 脏写（check 读旧戳、write 穿透锁定）在红态已由本脚本
    复现为 flip 64/64 错位 + 共享连接 commit 崩溃。

压力引擎复用 scripts/race_ry_f10_meta.py（与独立脚本 race_ry_f10_meta 同一套）。
本文件在修复前对基准代码红灯（拒改审计为 0、flip 错位 64/64）。
"""
from __future__ import annotations

import importlib.util
import os
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = ROOT / "scripts" / "race_ry_f10_meta.py"

_spec = importlib.util.spec_from_file_location("race_ry_f10_meta", _SCRIPT)
race = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(race)  # type: ignore[union-attr]

PRESSURE_ROUNDS = 128  # 压迫目标 > 110


@pytest.fixture(scope="module")
def race_env():
    old_env = os.environ.get("ROPEYARD_DB")
    fd, name = tempfile.mkstemp(prefix="ry_f10_race_meta_", suffix=".db", dir="/tmp")
    os.close(fd)
    db_path = Path(name)
    server, thread, base, _ = race.boot_server(db_path)
    try:
        yield {"base": base, "db": db_path}
    finally:
        race.shutdown_server(server, thread)
        if old_env is not None:
            os.environ["ROPEYARD_DB"] = old_env
        else:
            os.environ.pop("ROPEYARD_DB", None)
        try:
            db_path.unlink()
        except OSError:
            pass


def test_race_script_exists_and_pressure_above_110():
    """并发双请求脚本必须存在且默认压迫轮数大于 110。"""
    assert _SCRIPT.exists()
    src = _SCRIPT.read_text(encoding="utf-8")
    assert "Barrier" in src and "ThreadPoolExecutor" in src
    assert "default=130" in src or "rounds: int = 130" in src
    assert PRESSURE_ROUNDS > 110


def test_locked_burst_token_loser_denier_matches_pre_attack(race_env):
    """锁定改纤令牌争用：败方（并发改纤）正式纤度与攻击前一致，零漂移、审计齐。"""
    summary = race.run_locked_burst(race_env["base"], rounds=PRESSURE_ROUNDS, db_path=race_env["db"])
    assert summary["rounds"] == PRESSURE_ROUNDS
    assert summary["drift"] == [], f"已锁定批纤度被并发改写: {summary['drift'][:3]}"
    assert summary["patch_ok"] == 0, "存在改纤请求返回 200"
    assert summary["patch_denied"] == 2 * PRESSURE_ROUNDS, summary
    assert summary["faults"] == [], f"争用出现非预期状态: {summary['faults'][:3]}"
    assert summary["denied_audit_rows"] == 2 * PRESSURE_ROUNDS, (
        f"每笔败方改纤都应有拒改审计，实际 {summary['denied_audit_rows']}"
    )
    assert summary["passed"] is True


def test_flip_lock_vs_meta_contention_no_fault_and_loser_value_kept(race_env):
    """锁定翻转与改纤并发：服务不得崩；400 败方的正式纤度必须与攻击前一致。"""
    summary = race.run_flip(race_env["base"], rounds=64)
    assert summary["faults"] == [], f"争用打崩服务/出现 5xx: {summary['faults'][:3]}"
    assert summary["denied_drift"] == [], (
        f"被判负的改纤仍改写了正式纤度: {summary['denied_drift'][:3]}"
    )
    # 锁请求在 64 轮中全部健康返回（200 或业务 4xx，而非 5xx/连接异常）
    assert summary["lock_ok"] == 64
    assert summary["passed"] is True
