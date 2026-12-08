import json
import os
import struct

import pytest

from goose3 import pow as gpow
from goose3.params import MAX, POW_RANDOMX, params_for_test, get_params

VEC = os.path.join(os.path.dirname(__file__), "..", "..", "node", "crates", "goose-ffi", "tests", "vectors",
                   "randomx_golden.json")


def test_pow_test_hash_and_target_check():
    p = params_for_test()
    hdr = bytes(range(194))
    h = gpow.pow_hash(p, hdr)
    assert h == p.H("pow-test", hdr)
    assert gpow.meets_target(h, h)
    assert gpow.meets_target(h, MAX.to_bytes(32, "big"))
    assert not gpow.meets_target(h, (int.from_bytes(h, "big") - 1).to_bytes(32, "big"))
    assert gpow.meets_target(bytes(32), bytes(32))


def test_randomx_key_is_per_network_and_epoch():
    p = params_for_test()
    assert gpow.epoch_key(p, 0) == p.H("randomx-key", struct.pack("<Q", 0))
    assert gpow.epoch_key(p, 4095) == gpow.epoch_key(p, 0) != gpow.epoch_key(p, 4096)
    assert gpow.epoch_key(p, 4096) == p.H("randomx-key", struct.pack("<Q", 1))
    assert gpow.epoch_key(get_params("goosecoin-3-rehearsal"), 0) != gpow.epoch_key(p, 0)


def test_work_of_target():
    assert gpow.work_of_target(MAX) == 1
    assert gpow.work_of_target(MAX >> 1) == 2
    assert gpow.work_of_target(1) == 1 << 255
    assert gpow.work_of_target(MAX >> 12) == (1 << 256) // ((MAX >> 12) + 1) == 1 << 12


def test_randomx_known_answers():
    """Known answers made by the project's own library (node/crates/goose-ffi/tests/vectors)."""
    with open(VEC) as f:
        g = json.load(f)
    seen = 0
    for c in g["cases"][:6] + g["cases"][-3:]:
        got = gpow.randomx_hash(bytes.fromhex(c["key"]), bytes.fromhex(c["input"]))
        assert got.hex() == c["hash"]
        seen += 1
    assert seen == 9


def test_randomx_through_pow_hash():
    """POW_ALGO 1 goes through the epoch key and the 194 header bytes."""
    p = get_params("goosecoin-3-rehearsal")
    assert p.POW_ALGO == POW_RANDOMX
    hdr = bytes(range(194))
    assert gpow.pow_hash(p, hdr, height=5) == gpow.randomx_hash(gpow.epoch_key(p, 5), hdr)
    # the height is read from the header when not given: bytes 2..10 of `hdr` are small numbers
    h = struct.unpack_from("<Q", hdr, 2)[0]
    assert gpow.pow_hash(p, hdr) == gpow.randomx_hash(gpow.epoch_key(p, h), hdr)


# ---------------------------------------------------------------- RandomX memory (07 §5)

def _rss_mb():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS"):
                return int(line.split()[1]) // 1024


class _CountingLib:
    """Counts the calls that matter and passes everything on."""

    def __init__(self, lib):
        self.lib, self.calls = lib, {}

    def __getattr__(self, name):
        f = getattr(self.lib, name)

        def call(*a):
            self.calls[name] = self.calls.get(name, 0) + 1
            return f(*a)
        return call


def test_randomx_keeps_three_keys_and_does_not_rebuild_when_they_rotate():
    gpow.release_all()
    lib = gpow._load()
    proxy = _CountingLib(lib)
    gpow._lib = proxy
    try:
        keys = [bytes([k]) * 32 for k in range(3)]
        for rnd in range(4):
            for k in keys:
                gpow.randomx_hash(k, b"header")
        assert proxy.calls["randomx_init_cache"] == 3          # one cache per key, never rebuilt
        assert proxy.calls["randomx_create_vm"] == 3
        assert gpow.cached_keys() == keys
        # a fourth key frees the oldest: VM first, then cache
        gpow.randomx_hash(bytes([9]) * 32, b"header")
        assert gpow.cached_keys() == keys[1:] + [bytes([9]) * 32]
        assert proxy.calls["randomx_destroy_vm"] == 1 and proxy.calls["randomx_release_cache"] == 1
        # the answers are the same whether a cache was just built or kept
        assert gpow.randomx_hash(keys[1], b"header") == gpow.randomx_hash(keys[1], b"header")
    finally:
        gpow._lib = lib
        gpow.release_all()


@pytest.mark.slow
def test_randomx_memory_stays_bounded_over_many_epochs():
    """A sync that walks forward through 10 epochs: before the fix each evicted 256 MB cache was
    leaked and the process grew by about 257 MB per epoch."""
    gpow.release_all()
    p = params_for_test(POW_ALGO=1)
    before = _rss_mb()
    peak = before
    for epoch in range(10):
        gpow.pow_hash(p, bytes(194), height=epoch * p.EPOCH_BLOCKS + 5)
        peak = max(peak, _rss_mb())
    assert len(gpow.cached_keys()) == 3
    assert peak - before < 3 * 256 + 200, (before, peak)
    gpow.release_all()
    assert _rss_mb() - before < 300           # the memory really went back
