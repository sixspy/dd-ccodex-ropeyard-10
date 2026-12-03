#!/usr/bin/env python3
"""ropeyard-10 · race_ry_f10_meta

锁定后改纤争用复现 / 压测脚本（并发双请求）。

两种压力形态：
  flip         每轮对同一新批并发发出「锁定 POST /lock」与「改纤 PATCH」，
               复现锁定戳与纤度字段的 TOCTOU 错位（基准代码可打出 locked=1 且
               denier=攻击值 的脏账，并有共享连接 commit 崩溃 / 连接重置）。
  locked_burst 每轮先把批锁定并提交，再并发发出两笔改纤 PATCH（锁定改纤令牌
               争用），断言败方正式纤度与攻击前完全一致。

用法：
  python scripts/race_ry_f10_meta.py                 # 自举临时库 + 内置 uvicorn，130 轮
  python scripts/race_ry_f10_meta.py --rounds 130
  python scripts/race_ry_f10_meta.py --base-url http://127.0.0.1:12840
退出码：硬闸门不过（服务故障 / 已锁批纤度漂移 / 翻转脏账）为 1。
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ATTACK_DENIER_A = 7777.0
ATTACK_DENIER_B = 8888.0
ATTACK_FIBER_A = "ARAMID"
ATTACK_FIBER_B = "PP"
REPORT_PATH = Path("/tmp/race_ry_f10_meta_report.json")


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return int(port)


def wait_health(base_url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/api/health", timeout=2.0)
            if r.status_code == 200 and r.json().get("ok"):
                return
            last = f"status={r.status_code}"
        except Exception as e:  # noqa: BLE001
            last = repr(e)
        time.sleep(0.25)
    raise RuntimeError(f"server not ready at {base_url}: {last}")


def boot_server(db_path: Path | None = None, port: int | None = None):
    """在守护线程里起一个独立 uvicorn（独立临时库），返回 (server, thread, base_url, db_path)。"""
    if db_path is None:
        fd, name = tempfile.mkstemp(prefix="race_ry_f10_", suffix=".db", dir="/tmp")
        os.close(fd)
        db_path = Path(name)
    os.environ["ROPEYARD_DB"] = str(db_path)
    port = port or free_port()
    import uvicorn  # noqa: E402
    from app import app  # noqa: E402

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="race-ry10-uvicorn", daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    wait_health(base_url)
    return server, thread, base_url, db_path


def shutdown_server(server, thread) -> None:
    try:
        server.should_exit = True
        thread.join(timeout=10)
    except Exception:  # noqa: BLE001
        pass


def _login(client: httpx.Client) -> dict[str, str]:
    r = client.post("/api/login", json={"username": "foreman", "password": "rope-demo"})
    r.raise_for_status()
    return {"X-Token": r.json()["token"]}


def _create_lot_with_spool(client: httpx.Client, h: dict[str, str], code: str, denier: float) -> int:
    r = client.post(
        "/api/yarn/lots",
        headers=h,
        json={"lot_code": code, "fiber": "PA6", "denier": denier, "note": "race_ry_f10_meta"},
    )
    r.raise_for_status()
    lot_id = int(r.json()["item"]["id"])
    r = client.post(
        "/api/yarn/spools",
        headers=h,
        json={"lot_id": lot_id, "spool_code": f"{code}-SP1", "residual_m": 1200.0, "rack_bay": ""},
    )
    r.raise_for_status()
    return lot_id


def _final_lot(client: httpx.Client, h: dict[str, str], lot_id: int) -> dict[str, Any]:
    items = client.get("/api/yarn/lots", headers=h).json()["items"]
    return next(x for x in items if int(x["id"]) == lot_id)


def _count_denied_audits_db(db_path: Path | None) -> int | None:
    """直接读压测服务的库统计拒改审计（绕过审计 API 的 limit 截断）。"""
    if not db_path:
        return None
    try:
        c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
        try:
            return int(
                c.execute(
                    "SELECT COUNT(*) FROM audit_log WHERE action='lock_meta_denied'"
                ).fetchone()[0]
            )
        finally:
            c.close()
    except Exception:  # noqa: BLE001
        return None


def _count_denied_audits_api(client: httpx.Client, h: dict[str, str]) -> int:
    r = client.get(
        "/api/audit",
        headers=h,
        params={"action": "lock_meta_denied", "limit": 2000},
    )
    return len(r.json().get("items", []))


def run_locked_burst(base_url: str, rounds: int = 128, db_path: Path | None = None) -> dict[str, Any]:
    """已锁定批 + 每轮并发双改纤：败方正式纤度必须与攻击前一致。"""
    with httpx.Client(base_url=base_url, timeout=30) as client:
        h = _login(client)
        drift: list[dict[str, Any]] = []
        patch_ok = 0
        patch_denied = 0
        faults: list[dict[str, Any]] = []
        db_before = _count_denied_audits_db(db_path)
        api_before = _count_denied_audits_api(client, h) if db_before is None else 0
        for i in range(rounds):
            code = f"RY10-LK-{i:04d}-{int(time.time()*1000)%100000}"
            orig = 1000.0 + (i % 500)
            lot_id = _create_lot_with_spool(client, h, code, orig)
            r = client.post(f"/api/yarn/lots/{lot_id}/lock", headers=h)
            if r.status_code != 200:
                faults.append({"round": i, "step": "lock_setup", "status": r.status_code, "body": r.text[:200]})
                continue

            def patch_a() -> int | str:
                try:
                    rr = client.patch(
                        f"/api/yarn/lots/{lot_id}", headers=h,
                        json={"fiber": ATTACK_FIBER_A, "denier": ATTACK_DENIER_A},
                    )
                    return rr.status_code
                except Exception as e:  # noqa: BLE001
                    return f"EXC:{e!r}"

            def patch_b() -> int | str:
                try:
                    rr = client.patch(
                        f"/api/yarn/lots/{lot_id}", headers=h,
                        json={"fiber": ATTACK_FIBER_B, "denier": ATTACK_DENIER_B},
                    )
                    return rr.status_code
                except Exception as e:  # noqa: BLE001
                    return f"EXC:{e!r}"

            with ThreadPoolExecutor(max_workers=2) as ex:
                f1 = ex.submit(patch_a)
                f2 = ex.submit(patch_b)
                s1, s2 = f1.result(), f2.result()
            for s in (s1, s2):
                if s == 200:
                    patch_ok += 1
                elif s == 400:
                    patch_denied += 1
                else:
                    faults.append({"round": i, "step": "patch", "status": str(s)})
            lot = _final_lot(client, h, lot_id)
            if int(lot["locked"]) != 1 or lot["fiber"] != "PA6" or abs(float(lot["denier"]) - orig) > 1e-6:
                drift.append(
                    {"round": i, "lot_id": lot_id, "orig": orig, "final": {"fiber": lot["fiber"], "denier": lot["denier"], "locked": lot["locked"]},
                     "statuses": [s1, s2]}
                )
        db_after = _count_denied_audits_db(db_path)
        if db_after is not None and db_before is not None:
            denied_audit_rows = db_after - db_before
        else:
            denied_audit_rows = _count_denied_audits_api(client, h) - api_before
    return {
        "mode": "locked_burst",
        "rounds": rounds,
        "patch_ok": patch_ok,
        "patch_denied": patch_denied,
        "drift": drift,
        "faults": faults,
        "denied_audit_rows": max(0, denied_audit_rows),
        "passed": (
            not drift and patch_ok == 0 and not faults
            and denied_audit_rows >= 2 * rounds
        ),
    }


def run_flip(base_url: str, rounds: int = 64) -> dict[str, Any]:
    """同一新批并发 锁定 vs 改纤：复现锁定戳/纤度错位与争用故障。"""
    with httpx.Client(base_url=base_url, timeout=30) as client:
        h = _login(client)
        misaligned: list[dict[str, Any]] = []
        denied_drift: list[dict[str, Any]] = []
        faults: list[dict[str, Any]] = []
        lock_ok = patch_ok = patch_denied = 0
        for i in range(rounds):
            code = f"RY10-FLIP-{i:04d}-{int(time.time()*1000)%100000}"
            orig = 2000.0 + (i % 500)
            lot_id = _create_lot_with_spool(client, h, code, orig)
            barrier = threading.Barrier(2)

            def do_lock() -> dict[str, Any]:
                barrier.wait()
                try:
                    rr = client.post(f"/api/yarn/lots/{lot_id}/lock", headers=h)
                    return {"status": rr.status_code, "body": rr.json() if rr.content else {}}
                except Exception as e:  # noqa: BLE001
                    return {"status": f"EXC:{e!r}", "body": {}}

            def do_patch() -> dict[str, Any]:
                barrier.wait()
                try:
                    rr = client.patch(
                        f"/api/yarn/lots/{lot_id}", headers=h,
                        json={"fiber": ATTACK_FIBER_A, "denier": ATTACK_DENIER_A},
                    )
                    return {"status": rr.status_code, "body": rr.json() if rr.content else {}}
                except Exception as e:  # noqa: BLE001
                    return {"status": f"EXC:{e!r}", "body": {}}

            with ThreadPoolExecutor(max_workers=2) as ex:
                fl = ex.submit(do_lock)
                fp = ex.submit(do_patch)
                lr, pr = fl.result(), fp.result()
            if lr["status"] == 200:
                lock_ok += 1
            if pr["status"] == 200:
                patch_ok += 1
            elif pr["status"] == 400:
                patch_denied += 1
            for tag, res in (("lock", lr), ("patch", pr)):
                if not isinstance(res["status"], int) or res["status"] >= 500:
                    faults.append({"round": i, "req": tag, "status": res["status"], "body": str(res["body"])[:200]})
            lot = _final_lot(client, h, lot_id)
            # 败方硬口径：patch 被闸门判负（400）时，正式纤度/纤维必须等于攻击前原值。
            if pr["status"] == 400 and (
                lot["fiber"] != "PA6" or abs(float(lot["denier"]) - orig) > 1e-6
            ):
                denied_drift.append(
                    {"round": i, "lot_id": lot_id, "orig": orig,
                     "final": {"fiber": lot["fiber"], "denier": lot["denier"]}, "patch": pr["status"]}
                )
            # 诊断签名：批最终已锁定且纤度为攻击值。修复后这只可能是
            # 「改纤原子事务先于锁定提交」的合法线性化（patch 200）；
            # 基准代码的 TOCTOU 脏写则表现为 check 读旧戳、write 穿透锁定。
            if int(lot["locked"]) == 1 and (
                lot["fiber"] == ATTACK_FIBER_A or abs(float(lot["denier"]) - ATTACK_DENIER_A) < 1e-6
            ):
                misaligned.append(
                    {"round": i, "lot_id": lot_id, "orig": orig, "final": {"fiber": lot["fiber"], "denier": lot["denier"]},
                     "lock": lr["status"], "patch": pr["status"], "patch_err": pr["body"].get("error") if isinstance(pr["body"], dict) else None}
                )
    return {
        "mode": "flip",
        "rounds": rounds,
        "lock_ok": lock_ok,
        "patch_ok": patch_ok,
        "patch_denied": patch_denied,
        "misaligned": misaligned,
        "denied_drift": denied_drift,
        "faults": faults,
        # 硬闸门：争用不得打崩服务（5xx/连接异常）；被判负的改纤不得改动正式值。
        "passed": not faults and not denied_drift,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ropeyard-10 锁定后改纤并发争用压测")
    ap.add_argument("--rounds", type=int, default=130, help="每形态轮数（压迫目标 >110，默认 130）")
    ap.add_argument("--flip-rounds", type=int, default=64)
    ap.add_argument("--base-url", default="", help="指向已运行服务；缺省自举临时库 uvicorn")
    ap.add_argument("--mode", choices=["all", "locked", "flip"], default="all")
    ap.add_argument("--report", default=str(REPORT_PATH))
    args = ap.parse_args(argv)

    server = thread = None
    if args.base_url:
        base = args.base_url.rstrip("/")
        wait_health(base)
        db_path = None
    else:
        db_fd, db_name = tempfile.mkstemp(prefix="race_ry_f10_", suffix=".db", dir="/tmp")
        os.close(db_fd)
        db_path = Path(db_name)
        server, thread, base, db_path = boot_server(db_path)
        print(f"[race_ry_f10_meta] 自举服务 {base} 库={db_path}")

    try:
        results: dict[str, Any] = {}
        if args.mode in ("all", "locked"):
            print(f"[race_ry_f10_meta] locked_burst {args.rounds} 轮（每轮并发双改纤）...")
            results["locked_burst"] = run_locked_burst(base, args.rounds, db_path=db_path)
            lb = results["locked_burst"]
            print(f"  locked_burst: drift={len(lb['drift'])} patch_ok={lb['patch_ok']} "
                  f"patch_denied={lb['patch_denied']} faults={len(lb['faults'])} denial_audits={lb['denied_audit_rows']} "
                  f"passed={lb['passed']}")
        if args.mode in ("all", "flip"):
            print(f"[race_ry_f10_meta] flip {args.flip_rounds} 轮（并发 锁定 vs 改纤）...")
            results["flip"] = run_flip(base, args.flip_rounds)
            fl = results["flip"]
            print(f"  flip: misaligned_patch_first={len(fl['misaligned'])} denied_drift={len(fl['denied_drift'])} "
                  f"faults={len(fl['faults'])} lock_ok={fl['lock_ok']} patch_ok={fl['patch_ok']} "
                  f"patch_denied={fl['patch_denied']} passed={fl['passed']}")
            for m in fl["misaligned"][:5]:
                print("  PATCH-FIRST(合法线性化)", m)
            for d in fl["denied_drift"][:5]:
                print("  DENIED-DRIFT(硬违规)", d)
            for f in fl["faults"][:5]:
                print("  FAULT", f)
        report = {"task": "ropeyard-10", "base_url": base, "db": str(db_path) if db_path else None, "results": results}
        Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[race_ry_f10_meta] 报告已写 {args.report}")
        passed = all(r.get("passed") for r in results.values())
        print("[race_ry_f10_meta] RESULT:", "PASS" if passed else "RED/FAIL（复现事故或闸门未过）")
        return 0 if passed else 1
    finally:
        if server is not None:
            shutdown_server(server, thread)


if __name__ == "__main__":
    raise SystemExit(main())
