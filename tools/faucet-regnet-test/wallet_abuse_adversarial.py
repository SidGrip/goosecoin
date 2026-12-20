#!/usr/bin/env python3
"""Adversarial & recompiled-wallet edge-case test suite against real goosecoin-faucet/server.py.

Proves that a user compiling a modified Goosecoin wallet binary with altered gameplay/economic
metrics (disabled speed/step limits, spoofed goose_ko, spoofed force_egg, weakened escape_mult,
wiped cookies/timers, epoch roll farming, trajectory replay, robotic paths, tampered rocket
quantities/unpaid fires, forged client timestamps, /24 Sybil wallet flooding, and daily pool
exhaustion) CANNOT bypass server-side anti-abuse protections.
"""
from __future__ import annotations

import http.client
import json
import math
import os
import random
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

FAUCET_DIR = Path(os.environ.get("FAUCET_DIR", ".")).resolve()
sys.path.insert(0, str(FAUCET_DIR))

from bech32m import encode_goose_address  # noqa: E402
from server import BoundedThreadingHTTPServer, FaucetConfig, create_server  # noqa: E402


class MockLivePayoutSender:
    """Deterministic instant payout sender for live-mode anti-abuse testing (no real coins/keys)."""

    def __init__(self) -> None:
        self.mode = "live"
        self.calls: list[tuple[str, int]] = []
        self._lock = threading.Lock()

    def drain(self) -> None:
        with self._lock:
            pass

    def send_payout(
        self,
        to_address: str,
        amount_goose: str,
        expected_nonce: int | None = None,
    ) -> dict[str, Any]:
        _ = expected_nonce
        cents = int(round(float(amount_goose) * 100))
        with self._lock:
            idx = len(self.calls) + 1
            self.calls.append((to_address, cents))
        txid = f"{idx:064x}"
        return {"ok": True, "mode": "live", "txid": txid, "to": to_address, "amount_goose": amount_goose}


class MockNodeWatcher:
    """Stub chain watcher with no confirmed rocket payments (proves unpaid invoices never grant credits)."""

    configured = True

    def get_chain_status(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"height": 100, "hash": "0" * 64}

    def scan_confirmed_payment(self, *_args: Any, **_kwargs: Any) -> tuple[None, int]:
        return None, 100

    def is_block_canonical(self, *_args: Any, **_kwargs: Any) -> bool:
        return True

    def invalidate_account_cache(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def make_addr(seed_num: int) -> str:
    raw = bytes(((i * 41 + seed_num * 17 + 9) & 0xFF) for i in range(32))
    return encode_goose_address(raw)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def make_human_climb(duration_ms: int = 1350, jitter_seed: int = 1) -> list[dict[str, float]]:
    rng = random.Random(jitter_seed)
    pts: list[dict[str, float]] = []
    steps = 22
    t = 0.0
    for i in range(steps + 1):
        frac = i / steps
        x = 0.50 + math.sin(frac * math.pi * 2.1 + jitter_seed) * 0.028 + rng.uniform(-0.004, 0.004)
        y = 0.86 - frac * 0.62
        if i > 0:
            t += (duration_ms / steps) * rng.uniform(0.82, 1.18)
        pts.append({"x": round(max(0.05, min(0.95, x)), 4), "y": round(y, 4), "t": round(t, 1)})
    # Ensure last point reaches nest egg (0.50, 0.24)
    pts[-1] = {"x": 0.501, "y": 0.242, "t": round(float(duration_ms), 1)}
    return pts


def make_human_roundtrip(
    climb_ms: int = 1350,
    return_ms: int = 2100,
    jitter_seed: int = 1,
    fast_return: bool = False,
) -> tuple[list[dict[str, float]], list[dict[str, float]]]:
    rng = random.Random(jitter_seed + 1000)
    up = make_human_climb(climb_ms, jitter_seed)
    full = list(up)
    steps = 10 if fast_return else 28
    t = float(up[-1]["t"])
    for i in range(1, steps + 1):
        frac = i / steps
        x = 0.50 + math.cos(frac * math.pi * 2.3 + jitter_seed) * 0.032 + rng.uniform(-0.005, 0.005)
        y = 0.242 + frac * 0.62
        t += (return_ms / steps) * rng.uniform(0.84, 1.16)
        full.append({"x": round(max(0.05, min(0.95, x)), 4), "y": round(y, 4), "t": round(t, 1)})
    full[-1]["y"] = 0.865
    full[-1]["t"] = round(float(climb_ms + return_ms), 1)
    return up, full


class RawClient:
    """Simulates a custom / recompiled wallet talking directly to the faucet HTTP API."""

    def __init__(self, port: int, forwarded_ip: str = "198.51.100.10") -> None:
        self.port = port
        self.forwarded_ip = forwarded_ip
        self.cookie: str | None = None

    def req(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        send_cookie: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {
            "Host": f"127.0.0.1:{self.port}",
            "X-Forwarded-For": self.forwarded_ip,
            "User-Agent": "GoosecoinWallet-Tampered/1.0.2",
        }
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        if send_cookie and self.cookie:
            headers["Cookie"] = f"gf_id={self.cookie}"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        for hdr, val in resp.getheaders():
            if hdr.lower() == "set-cookie" and "gf_id=" in val:
                self.cookie = val.split("gf_id=", 1)[1].split(";", 1)[0].strip()
        conn.close()
        try:
            parsed = json.loads(data) if data else {}
        except Exception:
            parsed = {"_raw": data}
        return resp.status, parsed


def start_live_server(
    tmpdir: Path,
    name: str,
    *,
    daily_cap_goose: str = "50.00",
    subnet_hourly_cap: int = 8,
    bite_cooldown_secs: int = 1200,
    claim_cooldown_secs: int = 1200,
) -> tuple[BoundedThreadingHTTPServer, int, MockLivePayoutSender, str]:
    port = pick_free_port()
    don_addr = make_addr(900)
    cfg = FaucetConfig(
        host="127.0.0.1",
        port=port,
        mode="live",
        db_path=tmpdir / f"{name}.db",
        bite_cooldown_secs=bite_cooldown_secs,
        claim_cooldown_secs=claim_cooldown_secs,
        daily_cap_goose=daily_cap_goose,
        subnet_hourly_cap=subnet_hourly_cap,
        trust_proxy=True,
        trusted_proxies="127.0.0.1,::1",
        cookie_secure=False,
        hmac_secret=bytes([42] * 32),
        donation_address=don_addr,
        rocket_enabled=True,
        rocket_cost_goose="0.01",
        rocket_max_launches=2,
        rocket_ko_chance=0.10,
        rocket_min_confs=1,
    )
    sender = MockLivePayoutSender()
    srv, _ = create_server(cfg, payout_sender=sender, node_watcher=MockNodeWatcher())
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, port, sender, don_addr


def run_all() -> None:
    results: list[tuple[str, str]] = []

    def ok(name: str, detail: str) -> None:
        print(f"[PASS] {name}: {detail}")
        results.append((name, "PASS"))

    with tempfile.TemporaryDirectory(prefix="goose-wallet-abuse-") as td:
        tmpdir = Path(td)
        srv, port, sender, don_addr = start_live_server(tmpdir, "main-live")
        try:
            # Verify live config matches expected website parameters
            c0 = RawClient(port, "198.51.100.1")
            st_code, st_body = c0.req("GET", f"/api/status?address={make_addr(1)}")
            assert st_code == 200 and st_body.get("mode") == "live", st_body
            cfg = st_body["config"]
            assert cfg["bite_cooldown_secs"] == 1200 and cfg["claim_cooldown_secs"] == 1200, cfg
            sens = cfg["sensitivity"]
            assert (
                sens["safe_speed_px"] == 158
                and sens["danger_speed_px"] == 252
                and sens["bite_speed_px"] == 387
                and sens["max_step_px"] == 117
                and sens["speed_window_ms"] == 240
                and sens["min_roundtrip_ms"] == 2000
                and sens["proximity_radius_px"] == 220
                and abs(sens["proximity_boost"] - 2.65) < 1e-6
            ), sens
            ok("T0_LIVE_CONFIG_PARITY", "server live config matches 1200s timers & exact sensitivity")

            # T1: Recompiled wallet disables bite_speed_px (99999) and sprints in 400ms
            c1 = RawClient(port, "198.51.100.11")
            addr1 = make_addr(101)
            sc, r = c1.req("POST", "/api/attempt/start", {"address": addr1})
            assert sc == 200 and r.get("ok"), r
            tok = r["attempt_token"]
            time.sleep(0.35)
            fast_up = make_human_climb(duration_ms=300, jitter_seed=11)
            sc, r = c1.req("POST", "/api/attempt/pickup", {"attempt_token": tok, "trajectory": fast_up})
            assert r.get("bitten") is True and r.get("cooldown", {}).get("active") is True, r
            assert r["cooldown"]["retry_after_secs"] >= 1190, r
            ok("T1_FAST_SPRINT_DISABLED_CLIENT_BITE", f"server bit fast sprint, cooldown={r['cooldown']['retry_after_secs']}s")

            # T2: Recompiled wallet disables max_step_px (99999) and teleports straight to nest
            c2 = RawClient(port, "198.51.100.12")
            addr2 = make_addr(102)
            sc, r = c2.req("POST", "/api/attempt/start", {"address": addr2})
            assert sc == 200, r
            tok2 = r["attempt_token"]
            time.sleep(1.1)
            teleport = [
                {"x": 0.50, "y": 0.86, "t": 0},
                {"x": 0.51, "y": 0.84, "t": 250},
                {"x": 0.49, "y": 0.82, "t": 500},
                {"x": 0.50, "y": 0.80, "t": 750},
                {"x": 0.50, "y": 0.24, "t": 1000},  # giant 0.56 jump (> max_step_dist)
            ]
            sc, r = c2.req("POST", "/api/attempt/pickup", {"attempt_token": tok2, "trajectory": teleport})
            assert r.get("bitten") is True, r
            ok("T2_TELEPORT_DISABLED_MAX_STEP", f"server caught teleport jump ({r.get('reason')})")

            # T3: Recompiled wallet spoofs goose_ko=True without any KO grant
            c3 = RawClient(port, "198.51.100.13")
            addr3 = make_addr(103)
            sc, r = c3.req("POST", "/api/attempt/start", {"address": addr3, "demo_ko": True})
            assert sc == 200 and r.get("paid_ko_active") is False, r
            tok3 = r["attempt_token"]
            time.sleep(0.30)
            sc, r = c3.req(
                "POST",
                "/api/attempt/pickup",
                {"attempt_token": tok3, "trajectory": make_human_climb(260, 13), "goose_ko": True},
            )
            assert r.get("bitten") is True, r
            ok("T3_SPOOFED_GOOSE_KO_WITHOUT_GRANT", "server ignored client goose_ko=true & demo_ko in live mode")

            # T4: Recompiled wallet injects force_egg='golden' across 8 distinct wallets in live mode
            eggs_dealt: list[str] = []
            for i in range(8):
                ci = RawClient(port, f"198.51.101.{10 + i}")
                ai = make_addr(200 + i)
                sc, rs = ci.req("POST", "/api/attempt/start", {"address": ai})
                assert sc == 200, rs
                time.sleep(0.95)
                sc, rp = ci.req(
                    "POST",
                    "/api/attempt/pickup",
                    {
                        "attempt_token": rs["attempt_token"],
                        "trajectory": make_human_climb(1250, 200 + i),
                        "force_egg": "golden",
                    },
                )
                assert sc == 200 and rp.get("ok"), rp
                eggs_dealt.append(str(rp["egg_type"]))
            assert any(e != "golden" for e in eggs_dealt), f"force_egg leaked in live mode: {eggs_dealt}"
            ok("T4_SPOOFED_FORCE_EGG_GOLDEN_IN_LIVE", f"server ignored force_egg='golden' in live mode (rolled={eggs_dealt})")

            # T5: Recompiled wallet lowers escape_mult to 0.1 and sprints back after honest slow pickup
            c5 = RawClient(port, "198.51.102.15")
            addr5 = make_addr(305)
            sc, rs = c5.req("POST", "/api/attempt/start", {"address": addr5})
            assert sc == 200, rs
            tok5 = rs["attempt_token"]
            time.sleep(1.05)
            up5, fast_back5 = make_human_roundtrip(climb_ms=1300, return_ms=420, jitter_seed=305, fast_return=True)
            sc, rp = c5.req("POST", "/api/attempt/pickup", {"attempt_token": tok5, "trajectory": up5})
            assert sc == 200 and rp.get("ok"), rp
            time.sleep(1.1)  # wait past 2000ms total so ONLY the fast return leg trips server escape check
            sc, rc = c5.req("POST", "/api/attempt/claim", {"attempt_token": tok5, "trajectory": fast_back5})
            assert rc.get("bitten") is True and len(sender.calls) == 0, (rc, sender.calls)
            ok("T5_TAMPERED_ESCAPE_MULT_POST_PICKUP", f"server caught fast return leg ({rc.get('reason')}), 0 payouts")

            # T6: Recompiled wallet wipes gf_id cookie and zeroes local timer after bite -> still 429
            sc_retry, r_retry = c1.req("POST", "/api/attempt/start", {"address": addr1}, send_cookie=False)
            assert sc_retry == 429 and r_retry.get("cooldown", {}).get("active") is True, (sc_retry, r_retry)
            # Also try brand new wallet from the same bitten IP without cookie -> still 429
            sc_ip, r_ip = c1.req("POST", "/api/attempt/start", {"address": make_addr(999)}, send_cookie=False)
            assert sc_ip == 429 and r_ip.get("cooldown", {}).get("active") is True, (sc_ip, r_ip)
            ok("T6_COOLDOWN_WIPE_AND_COOKIE_DROP", "cookie wipe + fresh wallet on bitten IP both hard-blocked (429)")

            # T7: Recompiled wallet peeks egg on pickup, abandons, restarts 5x to farm Golden egg
            c7 = RawClient(port, "198.51.103.17")
            addr7 = make_addr(407)
            seen_tiers: list[str] = []
            for trial in range(5):
                sc, rs = c7.req("POST", "/api/attempt/start", {"address": addr7})
                assert sc == 200, rs
                time.sleep(0.95)
                sc, rp = c7.req(
                    "POST",
                    "/api/attempt/pickup",
                    {"attempt_token": rs["attempt_token"], "trajectory": make_human_climb(1250, 4070 + trial)},
                )
                assert sc == 200 and rp.get("ok"), rp
                seen_tiers.append(str(rp["egg_type"]))
            assert len(set(seen_tiers)) == 1, f"epoch roll changed across aborts: {seen_tiers}"
            ok("T7_EPOCH_ROLL_FARMING_ABORT_LOOP", f"all 5 peek-and-abort retries dealt identical tier ({seen_tiers[0]})")

            # T8: Recompiled wallet clones & replays an exact valid trajectory across two distinct wallets/IPs
            c8a = RawClient(port, "198.51.104.21")
            c8b = RawClient(port, "198.51.105.22")
            addr8a, addr8b = make_addr(501), make_addr(502)
            up8, full8 = make_human_roundtrip(climb_ms=1300, return_ms=2200, jitter_seed=501)
            sc, rs = c8a.req("POST", "/api/attempt/start", {"address": addr8a})
            assert sc == 200, rs
            time.sleep(1.1)
            sc, rp = c8a.req("POST", "/api/attempt/pickup", {"attempt_token": rs["attempt_token"], "trajectory": up8})
            assert sc == 200 and rp.get("ok"), rp
            time.sleep(1.1)
            sc, rc = c8a.req("POST", "/api/attempt/claim", {"attempt_token": rs["attempt_token"], "trajectory": full8})
            assert sc == 200 and rc.get("ok") and rc.get("bitten") is False, rc
            payouts_after_first = len(sender.calls)
            assert payouts_after_first == 1, payouts_after_first
            # Second wallet on totally different IP replays the EXACT same valid trajectory
            sc, rs2 = c8b.req("POST", "/api/attempt/start", {"address": addr8b})
            assert sc == 200, rs2
            time.sleep(1.1)
            sc, rp2 = c8b.req("POST", "/api/attempt/pickup", {"attempt_token": rs2["attempt_token"], "trajectory": up8})
            assert sc == 200 and rp2.get("ok"), rp2
            time.sleep(1.1)
            sc, rc2 = c8b.req("POST", "/api/attempt/claim", {"attempt_token": rs2["attempt_token"], "trajectory": full8})
            assert rc2.get("ok") is False or rc2.get("bitten") is True, rc2
            assert len(sender.calls) == payouts_after_first, "replayed trajectory paid out!"
            ok("T8_TRAJECTORY_REPLAY_BOT_CLONE", f"exact trajectory clone rejected (status={sc}, payouts={len(sender.calls)})")

            # T9: Recompiled wallet tampers with rocket quantity=5, checks unpaid invoice, & tries unpaid rocket fire
            c9 = RawClient(port, "198.51.106.25")
            addr9 = make_addr(609)
            sc_q, rq = c9.req("POST", "/api/rocket/invoice", {"address": addr9, "quantity": 5})
            assert sc_q == 400 and rq.get("ok") is False, (sc_q, rq)
            sc_ok, rok = c9.req("POST", "/api/rocket/invoice", {"address": addr9, "quantity": 1})
            assert sc_ok == 200 and rok.get("ok") is True and rok.get("quantity") == 1, (sc_ok, rok)
            sc_chk, rchk = c9.req("POST", "/api/rocket/check", {"invoice_id": rok["invoice_id"]})
            assert sc_chk == 200 and rchk.get("paid") is False and rchk.get("credits_ready", 0) == 0, (sc_chk, rchk)
            sc_f, rf = c9.req("POST", "/api/rocket/fire", {"address": addr9, "fire_key": "k" * 24})
            assert sc_f in (400, 402, 403, 409) and rf.get("ok") is False, (sc_f, rf)
            ok("T9_TAMPERED_ROCKET_METRICS", f"rejected qty=5 ({sc_q}), unpaid check paid=False, unpaid fire ({sc_f})")

            # T10: Compiled Sybil bot generates 10 fresh wallets from same /24 subnet (203.0.113.0/24)
            # Server live subnet_hourly_cap=8 must admit 8 claims and hard-reject #9 & #10 with 429!
            admitted = 0
            blocked_429 = 0
            for idx in range(10):
                cb = RawClient(port, f"203.0.113.{10 + idx}")
                ab = make_addr(700 + idx)
                sc_s, rs = cb.req("POST", "/api/attempt/start", {"address": ab})
                if sc_s == 429:
                    blocked_429 += 1
                    continue
                assert sc_s == 200 and rs.get("ok"), (idx, sc_s, rs)
                up_b, full_b = make_human_roundtrip(climb_ms=1250, return_ms=2250, jitter_seed=7000 + idx * 13)
                time.sleep(1.05)
                sc_p, rp = cb.req("POST", "/api/attempt/pickup", {"attempt_token": rs["attempt_token"], "trajectory": up_b})
                assert sc_p == 200 and rp.get("ok"), rp
                time.sleep(1.1)
                sc_c, rc = cb.req("POST", "/api/attempt/claim", {"attempt_token": rs["attempt_token"], "trajectory": full_b})
                assert sc_c == 200 and rc.get("ok"), (idx, sc_c, rc)
                admitted += 1
            assert admitted == 8 and blocked_429 == 2, f"expected 8 admitted / 2 blocked, got {admitted}/{blocked_429}"
            ok("T10_SYBIL_SUBNET_FLOOD_WALLET_GEN", "same /24 Sybil bot capped strictly at 8/hr (2 blocked w/ 429)")

            # T12: Recompiled wallet forges slow timestamps in 250ms wall-clock & tries robotic straight line
            c12a = RawClient(port, "198.51.107.30")
            sc, rs = c12a.req("POST", "/api/attempt/start", {"address": make_addr(801)})
            assert sc == 200, rs
            time.sleep(0.25)  # only 250ms real wall-clock elapsed!
            up_fake, full_fake = make_human_roundtrip(climb_ms=1400, return_ms=2200, jitter_seed=801)
            sc_p, rp = c12a.req("POST", "/api/attempt/pickup", {"attempt_token": rs["attempt_token"], "trajectory": up_fake})
            assert rp.get("bitten") is True, rp

            c12b = RawClient(port, "198.51.108.31")
            sc, rs = c12b.req("POST", "/api/attempt/start", {"address": make_addr(802)})
            assert sc == 200, rs
            robot_up = [{"x": 0.5000, "y": round(0.86 - i * 0.031, 4), "t": i * 95.0} for i in range(21)]
            robot_full = robot_up + [{"x": 0.5000, "y": round(0.24 + i * 0.031, 4), "t": (20 + i) * 95.0} for i in range(1, 21)]
            time.sleep(1.05)
            sc_p, rp = c12b.req("POST", "/api/attempt/pickup", {"attempt_token": rs["attempt_token"], "trajectory": robot_up})
            if rp.get("ok"):
                time.sleep(1.1)
                sc_c, rc = c12b.req("POST", "/api/attempt/claim", {"attempt_token": rs["attempt_token"], "trajectory": robot_full})
                assert rc.get("bitten") is True, rc
            else:
                assert rp.get("bitten") is True, rp
            ok("T12_FORGED_CLOCK_AND_ROBOTIC_PATH", "server wall-clock rejected forged timestamps AND robotic straight path")
        finally:
            srv.shutdown()
            srv.server_close()

        # T11: Dedicated small daily cap (1.00 GOOSE) -> never overpays & hard-503 when empty
        srv2, port2, sender2, _ = start_live_server(tmpdir, "small-cap-live", daily_cap_goose="1.00", subnet_hourly_cap=50)
        try:
            hit_empty = False
            for idx in range(40):
                cc = RawClient(port2, f"198.51.{120 + idx}.5")
                ac = make_addr(950 + idx)
                sc_s, rs = cc.req("POST", "/api/attempt/start", {"address": ac})
                if sc_s == 503:
                    hit_empty = True
                    break
                assert sc_s == 200 and rs.get("ok"), (idx, sc_s, rs)
                up_c, full_c = make_human_roundtrip(climb_ms=1250, return_ms=2250, jitter_seed=9500 + idx * 19)
                time.sleep(1.05)
                sc_p, rp = cc.req("POST", "/api/attempt/pickup", {"attempt_token": rs["attempt_token"], "trajectory": up_c})
                assert sc_p == 200 and rp.get("ok"), rp
                time.sleep(1.1)
                sc_c, rc = cc.req("POST", "/api/attempt/claim", {"attempt_token": rs["attempt_token"], "trajectory": full_c})
                if sc_c == 503:
                    hit_empty = True
                    break
                assert sc_c == 200 and rc.get("ok"), rc
            total_paid_cents = sum(cents for _, cents in sender2.calls)
            assert hit_empty, f"expected pool exhaustion 503 within 40 claims, paid={total_paid_cents}c"
            assert total_paid_cents <= 100, f"DAILY CAP EXCEEDED! paid {total_paid_cents}c > 100c"
            ok("T11_DAILY_POOL_EXHAUSTION_CAP", f"hard-stopped at 503; total paid {total_paid_cents}/100 cents (0 overpay)")
        finally:
            srv2.shutdown()
            srv2.server_close()

    print(f"\nALL {len(results)} ADVERSARIAL WALLET ABUSE TESTS PASSED!")


if __name__ == "__main__":
    run_all()
