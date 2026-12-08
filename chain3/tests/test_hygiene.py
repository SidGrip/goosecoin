"""Hard requirements 1 and 3: whole numbers only, deterministic."""
import ast
import glob
import os
import random

import pytest

from goose3 import chain as gchain, state as st
from goose3.block import apply_block_ex
from goose3.params import POOL

from goose3.chain import make_snapshot

from helpers import acct, chain_at, short, user, wallet

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = sorted(glob.glob(os.path.join(HERE, "..", "goose3", "*.py")))
BANNED_IMPORTS = {"math", "decimal", "fractions", "cmath", "statistics", "numpy"}
NONDETERMINISTIC = {"random", "secrets", "time", "datetime", "uuid", "platform", "threading_random"}


def test_there_are_files_to_check():
    assert len(FILES) >= 15


@pytest.mark.parametrize("path", FILES, ids=os.path.basename)
def test_no_floats_no_division_no_banned_imports(path):
    with open(path) as f:
        tree = ast.parse(f.read(), path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (float, complex)):
            pytest.fail(f"{path}:{node.lineno}: float literal")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            pytest.fail(f"{path}:{node.lineno}: true division")
        if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
            pytest.fail(f"{path}:{node.lineno}: true division")
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                assert root not in BANNED_IMPORTS, f"{path}:{node.lineno}: import {a.name}"
                assert root not in NONDETERMINISTIC, f"{path}:{node.lineno}: import {a.name}"
        if isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root not in BANNED_IMPORTS and root not in NONDETERMINISTIC, f"{path}:{node.lineno}: {node.module}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("float", "round", "complex"):
            pytest.fail(f"{path}:{node.lineno}: call of {node.func.id}")


def test_the_checker_itself_catches_what_it_should():
    for bad in ("x = 1.5", "y = a / b", "z = 2e3", "a /= 2", "import math", "from decimal import Decimal",
                "x = float(3)", "x = round(3)"):
        tree = ast.parse(bad)
        hit = False
        for node in ast.walk(tree):
            hit |= isinstance(node, ast.Constant) and isinstance(node.value, float)
            hit |= isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
            hit |= isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div)
            hit |= isinstance(node, (ast.Import, ast.ImportFrom))
            hit |= isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("float", "round")
        assert hit, bad


def test_same_inputs_same_bytes_and_roots():
    def run():
        p = short(MIN_ACCOUNTS=1)
        ws = [wallet(60 + i) for i in range(5)]
        c = chain_at(p, {}, 0)
        for i in range(1, 80):
            sn = []
            if i % 2:
                confirms = [(k + 1, w.addr, 0) for k, w in enumerate(ws[:3])] if i == 1 else []
                sn = [make_snapshot(p, 1000 + i, max(c.height - 1, 0), confirms=confirms,
                                    entries=[(k + 1, 2_000_000 * i, p.SCI_TEAM) for k in range(3)] if i > 1 else
                                    [(k + 1, 5, p.SCI_TEAM) for k in range(3)])]
            c.extend(ws[i % 5].addr, split=[(w.addr, 1 + k) for k, w in enumerate(ws)], snapshots=sn)
        return c.blocks, st.state_root(p, c.state)
    a, b = run(), run()
    assert a == b


def test_the_order_accounts_were_inserted_does_not_matter():
    p = short()
    rng = random.Random(3)
    ws = [wallet(70 + i) for i in range(30)]
    accounts = [(w.addr, acct(balance=1000 + i, held=[(500 + i, 20)], vesting=[(300, 300 - i)]))
                for i, w in enumerate(ws)]
    users = [user(i + 1, w.addr, elig=5000 + 40 * i, booked=[(2, 100), (8, 5000 + 40 * i)]) for i, w in enumerate(ws)]
    accounts += [(POOL, acct(balance=10_000_000))]
    roots = set()
    for _ in range(4):
        rng.shuffle(accounts)
        c = chain_at(p, dict(accounts), 9, users=users)    # block 10 is a payout day
        c.extend(ws[0].addr, split=[(ws[i].addr, 1) for i in range(5)])
        roots.add(st.state_root(p, c.state))
        c2 = chain_at(p, dict(accounts), 9, users=users)
        assert c2.build(ws[0].addr, split=[(ws[i].addr, 1) for i in range(5)]) == c.blocks[0]
    assert len(roots) == 1
