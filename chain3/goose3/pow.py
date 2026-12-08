"""04 §1 and §4: the proof of work, the target check and chain work.

POW_ALGO 2 (`pow-test`, goosecoin-3-test only): pow_hash = H("pow-test", header bytes).
POW_ALGO 1 (RandomX v1.2.1, default configuration): through ctypes, light mode, over the library
chain/lib/librandomx.so that the project already ships."""
import ctypes
import os
import struct
import threading

from .params import HEADER_XMRIG, POW_RANDOMX, POW_TEST


def epoch_key(params, height):
    """key = H("randomx-key", u64(EPOCH)), EPOCH = height // EPOCH_BLOCKS (04 §1)"""
    return params.H("randomx-key", struct.pack("<Q", height // params.EPOCH_BLOCKS))


def pow_hash(params, header_bytes, height=None):
    """The 32-byte proof-of-work hash of a header (194 or 190 bytes; the height is at byte 2 in both
    formats). `height` is only needed for
    RandomX when it should not be read from the header."""
    if params.POW_ALGO == POW_TEST:
        return params.H("pow-test", header_bytes)
    if params.POW_ALGO == POW_RANDOMX:
        if height is None:
            height = struct.unpack_from("<Q", header_bytes, 2)[0]
        return randomx_hash(epoch_key(params, height), header_bytes)
    raise ValueError("unknown POW_ALGO")


def meets_target(hash32, target32, fmt=1):
    """04 §1: be(pow_hash) <= be(target) in header format 1; le(pow_hash) <= be(target) in format 2 (the
    Monero rule: the hash is a little-endian number, so its last 8 bytes are its top 64 bits)."""
    order = "little" if fmt == HEADER_XMRIG else "big"
    return int.from_bytes(hash32, order) <= int.from_bytes(target32, "big")


def work_of_target(target_int):
    """04 §4: work(block) = 2^256 // (be(target) + 1), at least 1."""
    return max(1, (1 << 256) // (target_int + 1))


# ---------------------------------------------------------------- RandomX through ctypes

_FLAG_LARGE_PAGES = 1
KEEP_KEYS = 3         # 07 §5: the data of epochs e - 1, e and e + 1 of the tip
_lock = threading.RLock()
_entries = {}         # key to [cache pointer, VM pointer or None], least recently used first
_lib = None


def _load():
    global _lib
    if _lib is not None:
        return _lib
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.normpath(os.path.join(here, "..", "..", "chain", "lib", "librandomx.so"))
    if not os.path.exists(path):
        raise OSError(f"RandomX library not found at {path}")
    lib = ctypes.CDLL(path)
    vp, sz = ctypes.c_void_p, ctypes.c_size_t
    sigs = (("randomx_get_flags", ctypes.c_int, []),
            ("randomx_alloc_cache", vp, [ctypes.c_int]),
            ("randomx_init_cache", None, [vp, ctypes.c_char_p, sz]),
            ("randomx_release_cache", None, [vp]),
            ("randomx_create_vm", vp, [ctypes.c_int, vp, vp]),
            ("randomx_destroy_vm", None, [vp]),
            ("randomx_calculate_hash", None, [vp, ctypes.c_char_p, sz, ctypes.c_char_p]))
    for name, res, args in sigs:
        f = getattr(lib, name)
        f.restype, f.argtypes = res, args
    _lib = lib
    return lib


def _evict(lib, key):
    """Free one key's data: the VM built on the cache first, then the cache itself."""
    cache, vm = _entries.pop(key)
    if vm:
        lib.randomx_destroy_vm(vm)
    lib.randomx_release_cache(cache)


def release_all():
    """Free every cache and VM (for tests and for a node that shuts down)."""
    with _lock:
        lib = _load()
        for key in list(_entries):
            _evict(lib, key)


def cached_keys():
    """The keys whose data is held now, least recently used first."""
    with _lock:
        return list(_entries)


def randomx_hash(key, data):
    """RandomX(key, data), light mode. The data of the three most recently used keys is kept (a 256
    MB cache and one VM each), as 07 §5 asks for three epochs; a fourth key frees the oldest one, VM
    first and cache second, so the memory goes back. One lock covers the whole call: a VM is not
    shared between threads, and a cache is never freed while a hash is running on it."""
    lib = _load()
    flags = lib.randomx_get_flags() & ~_FLAG_LARGE_PAGES
    with _lock:
        entry = _entries.pop(key, None)
        if entry is None:
            while len(_entries) >= KEEP_KEYS:     # free the oldest first, so that no more than
                _evict(lib, next(iter(_entries)))  # KEEP_KEYS caches ever exist at one time
            cache = lib.randomx_alloc_cache(flags)
            if not cache:
                raise MemoryError("RandomX: no memory for the cache")
            lib.randomx_init_cache(cache, key, len(key))
            entry = [cache, None]
        _entries[key] = entry                     # now the most recently used
        if entry[1] is None:
            vm = lib.randomx_create_vm(flags, entry[0], None)
            if not vm:
                raise MemoryError("RandomX: could not create a VM")
            entry[1] = vm
        out = ctypes.create_string_buffer(32)
        lib.randomx_calculate_hash(entry[1], data, len(data), out)
        return out.raw
