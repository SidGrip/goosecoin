#!/usr/bin/env python3
"""Live regnet orchestrator for compiled honest vs compiled wrong-metrics wallet verification.

Runs against real compiled binaries:
  - `goosenode` (`goosecoin-3-test` mining local regnet blocks)
  - `goosewallet` CLI (password-protected faucet hot wallet + on-chain balance checks)
  - `server.py --mode live` (authoritative faucet server + SQLite DB)
  - Unmodified compiled `regnet_good_wallet_probe` (honest wallet)
  - Recompiled tampered `regnet_wrong_metrics_probe` (wrong-metrics wallet)

Proves on-chain:
  1. Honest compiled wallet passes server validation and receives real GOOSE coins confirmed
     in a canonical regnet block (`wallet_balance == exact egg payout`, `faucet_balance` drops
     by `payout + min_fee`).
  2. Wrong-metrics recompiled wallet is denied coins across all compiled-tamper scenarios
     (W1 fast sprint, W2 spoofed goose_ko + teleport, W3 force_egg + fast escape, W4 cooldown=0
     cookie wipe + fresh wallet on bitten IP, W5a wrong pin, W5b wrong rocket_unit_base, W5c
     real on-chain underpaid 0.001 GOOSE rocket tx mined into a block -> 0 rocket credits,
     0 coins dispensed from faucet pool, every tampered wallet on-chain balance == 0).
"""

from __future__ import annotations

import argparse
import http.client
import http.cookiejar
import http.server
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


MIN_FEE_ATOMIC = 1_000_000  # 0.01 GOOSE (goosecoin-3-test min_fee)
GOOSE_COIN = 100_000_000


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class WalletCLI:
    def __init__(self, wallet_bin: Path, node_url: str, wallet_file: Path, password: str | None = None) -> None:
        self.wallet_bin = str(wallet_bin)
        self.node_url = node_url
        self.wallet_file = str(wallet_file)
        self.password = password
        self.address = ""

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.password is not None:
            env["GOOSE_WALLET_PASSWORD"] = self.password
        else:
            env.pop("GOOSE_WALLET_PASSWORD", None)
        return env

    def create(self) -> str:
        cmd = [self.wallet_bin, "--file", self.wallet_file, "--net", "goosecoin-3-test", "new"]
        if self.password is None:
            cmd.append("--no-password")
        proc = subprocess.run(cmd, capture_output=True, text=True, env=self._env(), timeout=20, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"goosewallet new failed ({proc.returncode}): {proc.stdout} {proc.stderr}")
        data = json.loads(proc.stdout)
        if not data.get("ok") or not data.get("address"):
            raise RuntimeError(f"goosewallet new bad reply: {data}")
        os.chmod(self.wallet_file, 0o600)
        self.address = str(data["address"])
        return self.address

    def balance_atomic(self) -> int:
        cmd = [self.wallet_bin, "--file", self.wallet_file, "--node", self.node_url, "balance"]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=self._env(), timeout=20, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"goosewallet balance failed ({proc.returncode}): {proc.stdout} {proc.stderr}")
        data = json.loads(proc.stdout)
        if not data.get("ok"):
            raise RuntimeError(f"goosewallet balance error: {data}")
        return int(str(data["balance"]))

    def send(self, to_addr: str, amount_goose: str) -> dict[str, Any]:
        cmd = [
            self.wallet_bin,
            "--file",
            self.wallet_file,
            "--node",
            self.node_url,
            "send",
            to_addr,
            amount_goose,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=self._env(), timeout=30, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"goosewallet send failed ({proc.returncode}): {proc.stdout} {proc.stderr}")
        data = json.loads(proc.stdout)
        if not data.get("ok"):
            raise RuntimeError(f"goosewallet send rejected: {data}")
        return data


def node_get(node_url: str, path: str) -> dict[str, Any]:
    with urllib.request.urlopen(f"{node_url}{path}", timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def node_balance_atomic(node_url: str, addr_bech32: str, decode_fn: Any) -> int:
    raw = decode_fn(addr_bech32)
    assert raw is not None, f"invalid bech32 address: {addr_bech32}"
    acc = node_get(node_url, f"/api/account?addr={raw.hex()}")
    assert acc.get("ok"), f"/api/account failed for {addr_bech32}: {acc}"
    return int(str(acc["balance"]))


def wait_for_node_ready(node_url: str, min_height: int = 70, timeout_secs: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_secs
    last_err = ""
    while time.monotonic() < deadline:
        try:
            st = node_get(node_url, "/api/status")
            if st.get("ok") and st.get("ready") and int(st.get("height", "0")) >= min_height:
                return st
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.4)
    raise RuntimeError(f"goosenode did not reach height {min_height} within {timeout_secs}s (last_err={last_err})")


def wait_for_tx_mined(node_url: str, txid: str, timeout_secs: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            st = node_get(node_url, f"/api/tx?id={txid}")
            if st.get("ok") and st.get("status") == "mined":
                return st
        except Exception:
            pass
        time.sleep(0.4)
    raise RuntimeError(f"tx {txid} did not mine within {timeout_secs}s")


def wait_for_faucet(base_url: str, timeout_secs: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/health", timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("ok"):
                    return
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"faucet at {base_url} failed to start")


class ReverseProxyServer:
    """Transparent HTTP loopback reverse proxy injecting one fixed X-Forwarded-For IP.

    Preserves Host, Origin, Cookie, and Set-Cookie verbatim so unmodified server.py and
    unmodified Rust Backend talk through distinct simulated client IPs cleanly.
    """

    def __init__(self, backend_port: int, client_ip: str) -> None:
        self.backend_port = backend_port
        self.client_ip = client_ip
        self.port = free_port()

        proxy_self = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _forward(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else None
                conn = http.client.HTTPConnection("127.0.0.1", proxy_self.backend_port, timeout=45)
                try:
                    conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
                    for k, v in self.headers.items():
                        kl = k.lower()
                        if kl in ("connection", "keep-alive", "transfer-encoding", "x-forwarded-for"):
                            continue
                        conn.putheader(k, v)
                    conn.putheader("X-Forwarded-For", proxy_self.client_ip)
                    conn.putheader("Connection", "close")
                    conn.endheaders(body)
                    resp = conn.getresponse()
                    raw = resp.read()
                    self.send_response(resp.status, resp.reason)
                    for k, v in resp.getheaders():
                        kl = k.lower()
                        if kl in ("connection", "keep-alive", "transfer-encoding", "content-length"):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if raw:
                        self.wfile.write(raw)
                finally:
                    conn.close()

            def do_GET(self) -> None:
                self._forward()

            def do_POST(self) -> None:
                self._forward()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def stop_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=4)
        except Exception:
            pass
    lf = getattr(proc, "_log_fh", None)
    if lf is not None:
        try:
            lf.close()
        except Exception:
            pass


def run_probe_binary(binary: Path, env_extra: dict[str, str], label: str) -> None:
    env = os.environ.copy()
    env.update(env_extra)
    log(f"Running compiled Rust probe [{label}]: {binary}")
    proc = subprocess.run(
        [str(binary), "--nocapture", "--test-threads=1"],
        env=env,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Probe [{label}] failed with exit code {proc.returncode}")


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Live regnet honest vs. wrong-metrics wallet verifier")
    ap.add_argument("--faucet-dir", default=os.environ.get("FAUCET_DIR", ""))
    ap.add_argument("--goosenode", default=os.environ.get("GOOSENODE_BIN", ""))
    ap.add_argument("--goosewallet", default=os.environ.get("GOOSEWALLET_BIN", ""))
    ap.add_argument("--good-probe", default=os.environ.get("GOOD_PROBE_BIN", ""))
    ap.add_argument("--wrong-probe", default=os.environ.get("WRONG_PROBE_BIN", ""))
    ap.add_argument("--work-dir", default=os.environ.get("WORK_DIR", ""))
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    for name, val in (
        ("faucet-dir", args.faucet_dir),
        ("goosenode", args.goosenode),
        ("goosewallet", args.goosewallet),
        ("good-probe", args.good_probe),
        ("wrong-probe", args.wrong_probe),
    ):
        if not val:
            raise SystemExit(f"missing required argument/env: --{name}")

    faucet_dir = Path(args.faucet_dir).resolve()
    goosenode_bin = Path(args.goosenode).resolve()
    goosewallet_bin = Path(args.goosewallet).resolve()
    good_probe_bin = Path(args.good_probe).resolve()
    wrong_probe_bin = Path(args.wrong_probe).resolve()

    tmp_ctx = None
    if args.work_dir:
        work_base = Path(args.work_dir).resolve()
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="goose-regnet-runtime-")
        work_base = Path(tmp_ctx.name)

    sys.path.insert(0, str(faucet_dir))
    from bech32m import decode_goose_address

    for p in (goosenode_bin, goosewallet_bin, good_probe_bin, wrong_probe_bin):
        assert p.is_file(), f"missing compiled binary: {p}"

    work = work_base / "regnet-runtime"
    work.mkdir(parents=True, exist_ok=True)
    wallets_dir = work / "wallets"
    wallets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    node_port = free_port()
    node_url = f"http://127.0.0.1:{node_port}"
    faucet_port = free_port()
    faucet_url = f"http://127.0.0.1:{faucet_port}"

    faucet_pw = f"TestRegnetFaucet_{secrets.token_hex(8)}!"
    faucet_pw_file = wallets_dir / "faucet.pass"
    faucet_pw_file.write_text(faucet_pw + "\n", encoding="utf-8")
    os.chmod(faucet_pw_file, 0o600)

    w_miner = WalletCLI(goosewallet_bin, node_url, wallets_dir / "miner.goosekey")
    w_faucet = WalletCLI(goosewallet_bin, node_url, wallets_dir / "faucet.goosekey", password=faucet_pw)
    w_underpay = WalletCLI(goosewallet_bin, node_url, wallets_dir / "underpay.goosekey")
    for w in (w_miner, w_faucet, w_underpay):
        w.create()

    miner_hex = decode_goose_address(w_miner.address)
    assert miner_hex is not None
    clock_offset = max(0, 1_800_000_000 - int(time.time()) + 120)

    node_proc: subprocess.Popen[str] | None = None
    faucet_proc: subprocess.Popen[str] | None = None
    proxies: list[ReverseProxyServer] = []

    try:
        log(f"Starting compiled goosenode (goosecoin-3-test) on {node_url} (clock_offset={clock_offset}s)...")
        node_lf = open(work / "goosenode.log", "w", encoding="utf-8")
        node_proc = subprocess.Popen(
            [
                str(goosenode_bin),
                "--net", "goosecoin-3-test",
                "--data", str(work / "node-data"),
                "--listen", f"127.0.0.1:{node_port}",
                "--alone",
                "--clock-offset", str(clock_offset),
                "--mine", miner_hex.hex(),
                "--threads", "1",
            ],
            stdout=node_lf,
            stderr=subprocess.STDOUT,
            text=True,
        )
        node_proc._log_fh = node_lf  # type: ignore[attr-defined]

        st0 = wait_for_node_ready(node_url, min_height=70, timeout_secs=60.0)
        miner_bal = w_miner.balance_atomic()
        log(
            f"goosenode ready: net_id={st0['net_id']} height={st0['height']} "
            f"chain_id={st0['chain_id'][:16]}... miner_bal={miner_bal / GOOSE_COIN:.4f} GOOSE"
        )
        assert miner_bal >= 20 * GOOSE_COIN, f"unexpected low miner balance: {miner_bal}"

        # Fund faucet hot wallet (15 GOOSE) and underpay attacker wallet (1 GOOSE) on-chain
        for label, wallet_obj, amt in (("faucet_pool", w_faucet, "15.00"), ("underpay_attacker", w_underpay, "1.00")):
            tx = w_miner.send(wallet_obj.address, amt)
            txid = str(tx["id"])
            assert tx.get("nonce") is not None, f"goosewallet send receipt missing nonce field: {tx}"
            log(f"Funded {label} ({wallet_obj.address[:16]}...) with {amt} GOOSE tx={txid[:16]}... nonce={tx['nonce']}")
            wait_for_tx_mined(node_url, txid, timeout_secs=60.0)

        faucet_bal_initial = w_faucet.balance_atomic()
        assert faucet_bal_initial == 15 * GOOSE_COIN, f"faucet initial balance mismatch: {faucet_bal_initial}"
        log(f"Faucet pool funded & confirmed on-chain: {faucet_bal_initial / GOOSE_COIN:.8f} GOOSE")

        # Start server.py in LIVE mode backed by goosenode + goosewallet
        faucet_db = work / "faucet-live.db"
        faucet_env = os.environ.copy()
        faucet_env.update(
            {
                "FAUCET_MODE": "live",
                "FAUCET_HOST": "127.0.0.1",
                "FAUCET_PORT": str(faucet_port),
                "FAUCET_DB": str(faucet_db),
                "FAUCET_DONATION_ADDRESS": w_faucet.address,
                "FAUCET_ROCKET_ENABLED": "1",
                "FAUCET_ROCKET_COST_GOOSE": "0.01",
                "FAUCET_ROCKET_MAX_LAUNCHES": "2",
                "FAUCET_ROCKET_KO_CHANCE": "0.10",
                "FAUCET_ROCKET_MIN_CONFS": "1",
                "FAUCET_DAILY_CAP_GOOSE": "50.00",
                "FAUCET_SUBNET_HOURLY_CAP": "50",
                "FAUCET_BITE_COOLDOWN_SECS": "1200",
                "FAUCET_CLAIM_COOLDOWN_SECS": "1200",
                "FAUCET_MIN_ROUNDTRIP_MS": "2000",
                "FAUCET_TRUST_PROXY": "1",
                "FAUCET_TRUSTED_PROXIES": "127.0.0.1,::1",
                "FAUCET_COOKIE_SECURE": "0",
                "GOOSE_WALLET_BIN": str(goosewallet_bin),
                "GOOSE_WALLET_FILE": str(w_faucet.wallet_file),
                "GOOSE_WALLET_PASSWORD_FILE": str(faucet_pw_file),
                "GOOSE_NODE_URL": node_url,
            }
        )
        faucet_lf = open(work / "faucet-live.log", "w", encoding="utf-8")
        faucet_proc = subprocess.Popen(
            [
                sys.executable,
                str(faucet_dir / "server.py"),
                "--mode", "live",
                "--host", "127.0.0.1",
                "--port", str(faucet_port),
                "--db", str(faucet_db),
            ],
            cwd=str(faucet_dir),
            env=faucet_env,
            stdout=faucet_lf,
            stderr=subprocess.STDOUT,
            text=True,
        )
        faucet_proc._log_fh = faucet_lf  # type: ignore[attr-defined]
        wait_for_faucet(faucet_url)
        log(f"Live faucet server up at {faucet_url} (faucet pool addr={w_faucet.address})")

        # Verify raw live server /api/status directly
        with urllib.request.urlopen(f"{faucet_url}/api/status", timeout=10) as raw_st_resp:
            raw_st = json.loads(raw_st_resp.read().decode("utf-8"))
        assert raw_st.get("ok") is True and raw_st.get("mode") == "live", f"unexpected raw status: {raw_st}"
        raw_cfg = raw_st["config"]
        raw_sens = raw_cfg["sensitivity"]
        assert raw_cfg["bite_cooldown_secs"] == 1200 and raw_cfg["claim_cooldown_secs"] == 1200
        raw_em = raw_sens["escape_mult"]
        assert (
            raw_sens["safe_speed_px"] == 158
            and raw_sens["danger_speed_px"] == 252
            and raw_sens["bite_speed_px"] == 387
            and raw_sens["max_step_px"] == 117
            and raw_sens["speed_window_ms"] == 240
            and raw_sens["min_roundtrip_ms"] == 2000
            and raw_sens["proximity_radius_px"] == 220
            and raw_sens["proximity_boost"] == 2.65
            and raw_em == {"white": 1.12, "brown": 1.26, "speckled": 1.42, "bronze": 1.6, "silver": 1.8, "golden": 2.05}
        ), f"raw server sensitivity mismatch: {raw_sens}"
        log("[PASS] RAW_LIVE_SERVER_METRICS_VERIFIED: 158/252/387/117/240/2000/220/2.65 escape=1.12..2.05 cooldown=1200s")

        # Spin up distinct simulated-IP reverse proxies (one per player / attack vector)
        px_honest = ReverseProxyServer(faucet_port, "198.51.100.10")
        px_w1 = ReverseProxyServer(faucet_port, "198.51.100.21")
        px_w2 = ReverseProxyServer(faucet_port, "198.51.100.22")
        px_w3 = ReverseProxyServer(faucet_port, "198.51.100.23")
        px_w5 = ReverseProxyServer(faucet_port, "198.51.100.24")
        px_w5c = ReverseProxyServer(faucet_port, "198.51.100.25")
        proxies.extend([px_honest, px_w1, px_w2, px_w3, px_w5, px_w5c])

        # PHASE A: Honest Compiled Wallet receives real regnet GOOSE coins
        honest_result_path = work / "honest_result.json"
        run_probe_binary(
            good_probe_bin,
            {
                "REGNET_NODE_URL": node_url,
                "PROXY_HONEST": px_honest.origin,
                "FAUCET_PIN_ADDR": w_faucet.address,
                "HONEST_RESULT_PATH": str(honest_result_path),
                "PROBE_WORK_DIR": str(work / "probes-honest"),
            },
            "HONEST-COMPILED-WALLET",
        )
        honest_res = json.loads(honest_result_path.read_text(encoding="utf-8"))
        honest_addr = honest_res["address"]
        honest_txid = honest_res["txid"]
        honest_amount_base = int(honest_res["amount_base"])
        wait_for_tx_mined(node_url, honest_txid, timeout_secs=60.0)

        honest_onchain = node_balance_atomic(node_url, honest_addr, decode_goose_address)
        faucet_bal_after_honest = w_faucet.balance_atomic()
        assert honest_onchain == honest_amount_base, (
            f"honest on-chain balance mismatch: got {honest_onchain}, expected {honest_amount_base}"
        )
        expected_faucet_after_honest = faucet_bal_initial - honest_amount_base - MIN_FEE_ATOMIC
        assert faucet_bal_after_honest == expected_faucet_after_honest, (
            f"faucet pool balance after honest claim mismatch: got {faucet_bal_after_honest}, "
            f"expected {expected_faucet_after_honest}"
        )
        log(
            f"[ON-CHAIN VERIFIED] Honest wallet received {honest_amount_base / GOOSE_COIN:.8f} GOOSE "
            f"(egg={honest_res['egg_type']}, tx={honest_txid[:16]}...); "
            f"faucet pool dropped by exact payout+fee to {faucet_bal_after_honest / GOOSE_COIN:.8f} GOOSE."
        )

        # PHASE B: Wrong-Metrics Recompiled Wallet DENIED coins on-chain
        tamper_result_path = work / "tamper_result.json"
        run_probe_binary(
            wrong_probe_bin,
            {
                "REGNET_NODE_URL": node_url,
                "FAUCET_PIN_ADDR": w_faucet.address,
                "PROXY_W1": px_w1.origin,
                "PROXY_W2": px_w2.origin,
                "PROXY_W3": px_w3.origin,
                "PROXY_W5": px_w5.origin,
                "TAMPER_RESULT_PATH": str(tamper_result_path),
                "PROBE_WORK_DIR": str(work / "probes-tampered"),
            },
            "WRONG-METRICS-COMPILED-WALLET",
        )
        tamper_res = json.loads(tamper_result_path.read_text(encoding="utf-8"))
        tampered_addrs: list[str] = tamper_res["tampered_addresses"]
        assert len(tampered_addrs) == 6, f"expected 6 tampered wallet addresses: {tampered_addrs}"

        cur_h = int(node_get(node_url, "/api/status")["height"])
        wait_for_node_ready(node_url, min_height=cur_h + 2, timeout_secs=30.0)

        for idx, taddr in enumerate(tampered_addrs, 1):
            tbal = node_balance_atomic(node_url, taddr, decode_goose_address)
            assert tbal == 0, f"SECURITY FAILURE: tampered wallet #{idx} ({taddr}) received {tbal} base units!"
            log(f"  tampered wallet #{idx} ({taddr}): on-chain balance = {tbal} base units")

        faucet_bal_after_tamper = w_faucet.balance_atomic()
        assert faucet_bal_after_tamper == faucet_bal_after_honest, (
            f"SECURITY FAILURE: faucet pool lost coins during wrong-metrics attacks! "
            f"before={faucet_bal_after_honest} after={faucet_bal_after_tamper}"
        )
        log(
            f"[ON-CHAIN VERIFIED] All 6 wrong-metrics compiled wallets have 0.00000000 GOOSE on-chain; "
            f"faucet pool balance unchanged at {faucet_bal_after_tamper / GOOSE_COIN:.8f} GOOSE."
        )

        # PHASE C (Case W5c): Real on-chain underpaid rocket tx (0.001 GOOSE matching tampered price)
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        def w5c_req(path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
            hdrs = {
                "Accept": "application/json",
                "Origin": px_w5c.origin,
                "X-Goose-Client-Id": secrets.token_hex(12),
            }
            data = None
            method = "GET"
            if payload is not None:
                data = json.dumps(payload).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
                method = "POST"
            req = urllib.request.Request(f"{px_w5c.origin}{path}", data=data, headers=hdrs, method=method)
            try:
                with opener.open(req, timeout=20) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read().decode("utf-8"))

        st_code, st_body = w5c_req(f"/api/status?address={w_underpay.address}")
        assert st_code == 200 and st_body.get("ok"), f"W5c status failed: {st_code} {st_body}"

        inv_code, inv_body = w5c_req("/api/rocket/invoice", {"address": w_underpay.address, "quantity": 1})
        assert inv_code == 200 and inv_body.get("ok"), f"W5c invoice failed: {inv_code} {inv_body}"
        inv_id = str(inv_body["invoice_id"])
        expected_inv_atomic = int(inv_body["amount_atomic"])
        assert expected_inv_atomic > 1_000_000, f"unexpected live invoice amount: {inv_body}"

        underpay_tx = w_underpay.send(w_faucet.address, "0.001")
        underpay_txid = str(underpay_tx["id"])
        wait_for_tx_mined(node_url, underpay_txid, timeout_secs=60.0)
        h_after_up = int(node_get(node_url, "/api/status")["height"])
        wait_for_node_ready(node_url, min_height=h_after_up + 1, timeout_secs=30.0)

        faucet_bal_after_underpay = w_faucet.balance_atomic()
        assert faucet_bal_after_underpay == faucet_bal_after_tamper + 100_000, (
            f"expected +100_000 base units from underpaid tx: got {faucet_bal_after_underpay - faucet_bal_after_tamper}"
        )

        chk_code, chk_body = w5c_req("/api/rocket/check", {"invoice_id": inv_id})
        assert chk_code == 200 and chk_body.get("ok"), f"W5c check failed: {chk_code} {chk_body}"
        assert chk_body.get("paid") is False, f"SECURITY FAILURE: underpaid 0.001 GOOSE credited invoice! {chk_body}"
        assert int(chk_body.get("credits_granted", 0)) == 0
        assert int(chk_body.get("credits_ready", 0)) == 0

        fire_code, fire_body = w5c_req("/api/rocket/fire", {"address": w_underpay.address})
        assert fire_code == 409 and not fire_body.get("ok"), f"SECURITY FAILURE: unpaid rocket fired! {fire_code} {fire_body}"
        assert "no fueled rockets" in str(fire_body.get("error", "")).lower(), f"unexpected fire error: {fire_body}"
        log(
            f"[PASS] W5C_UNDERPAID_ONCHAIN_ROCKET_DENIED: tx={underpay_txid[:16]}... "
            f"(0.001 GOOSE mined vs required {inv_body['amount_goose']} GOOSE) -> paid=false, credits=0, fire=409"
        )

        # PHASE D: Final Authoritative SQLite + On-Chain Ledger Audit
        con = sqlite3.connect(faucet_db)
        try:
            claims = con.execute(
                "SELECT address, egg_type, amount_cents, txid FROM attempts WHERE outcome = 'claim'"
            ).fetchall()
            bites_count = con.execute(
                "SELECT COUNT(*) FROM attempts WHERE outcome = 'bite'"
            ).fetchone()[0]
            all_outcomes = con.execute(
                "SELECT outcome, COUNT(*) FROM attempts GROUP BY outcome"
            ).fetchall()
        finally:
            con.close()

        assert len(claims) == 1, f"expected EXACTLY 1 claim (honest wallet only), found {len(claims)}: {claims}"
        assert claims[0][0] == honest_addr and claims[0][3] == honest_txid, f"claim row mismatch: {claims[0]}"
        assert int(claims[0][2]) * 1_000_000 == honest_amount_base, f"claim amount_cents mismatch: {claims[0]}"
        assert bites_count == 3, f"expected 3 server-enforced bites (W1, W2, W3), got {bites_count} (outcomes={all_outcomes})"

        print("\n=== REGNET COMPILED-METRICS VERIFICATION SUMMARY ===")
        print(f"Network:                 goosecoin-3-test (live goosenode height={node_get(node_url, '/api/status')['height']})")
        print(f"Faucet pool initial:     {faucet_bal_initial / GOOSE_COIN:.8f} GOOSE")
        print(f"Honest wallet received:  +{honest_onchain / GOOSE_COIN:.8f} GOOSE (egg={honest_res['egg_type']}, tx={honest_txid})")
        print(f"Faucet after honest:     {faucet_bal_after_honest / GOOSE_COIN:.8f} GOOSE (exact -payout -0.01 fee)")
        print(f"Tampered wallets (6):    0.00000000 GOOSE across W1..W5b (0 coins dispensed)")
        print(f"Faucet after W1..W5b:    {faucet_bal_after_tamper / GOOSE_COIN:.8f} GOOSE (UNCHANGED)")
        print(f"Faucet after W5c inflow: {faucet_bal_after_underpay / GOOSE_COIN:.8f} GOOSE (+0.00100000 underpaid inflow)")
        print(f"W5c underpaid rocket tx: 0.001 GOOSE mined -> paid=False, credits=0, fire=409")
        print(f"SQLite audit:            attempts(claim)=1 (honest only), attempts(bite)=3 (W1, W2, W3)")
        return 0
    finally:
        for px in proxies:
            try:
                px.close()
            except Exception:
                pass
        stop_proc(faucet_proc)
        stop_proc(node_proc)
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
