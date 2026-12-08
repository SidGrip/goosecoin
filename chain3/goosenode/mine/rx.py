"""RandomX for mining and for the pool's share checks: one VM for each thread over key data that
is built once.

LIB-Q1: `goose3/pow.py` keeps one VM for each key behind one lock (right for a node that checks
blocks) and has no
fast mode, so it cannot give a miner a VM for each thread. This file does not copy it: it reuses
only the way
`pow` finds and loads the native library (`pow._load()`) and declares the few more functions it
needs (the dataset
calls). What the library should offer instead: a public `pow.key_data(key, fast)` that returns a
counted handle on
the cache (and dataset), and `pow.new_vm(handle)`, so that the core and the miner share one 256
MiB cache for a
key instead of each holding one. Until then a node that mines holds the cache of its core and the
cache of this
store (two times 256 MiB for the key of the tip)."""
import ctypes
import logging
import threading

from goose3 import pow as gpow
from goose3.params import POW_TEST

log = logging.getLogger("goosenode.mine")

_FLAG_FULL_MEM = 4
_FLAG_LARGE_PAGES = 1
KEEP_KEYS = 3                  # 07 §5: the data of epochs e - 1, e and e + 1
_declared = False


def _lib():
    global _declared
    lib = gpow._load()
    if not _declared:
        vp, ul = ctypes.c_void_p, ctypes.c_ulong
        for name, res, args in (("randomx_alloc_dataset", vp, [ctypes.c_int]),
                                ("randomx_dataset_item_count", ul, []),
                                ("randomx_init_dataset", None, [vp, vp, ul, ul]),
                                ("randomx_release_dataset", None, [vp])):
            f = getattr(lib, name)
            f.restype, f.argtypes = res, args
        _declared = True
    return lib


class KeyData:
    """The cache (and in fast mode the dataset) of one key, with a count of the VMs that stand on
    it."""

    def __init__(self, key, fast):
        self.key, self.fast = key, fast
        self.cache = self.dataset = None
        self.users = 0
        self.dead = False
        self.error = None
        self.ready = threading.Event()

    def build(self, init_threads=1):
        lib = _lib()
        flags = lib.randomx_get_flags() & ~_FLAG_LARGE_PAGES
        cache = lib.randomx_alloc_cache(flags)
        if not cache:
            raise MemoryError("RandomX: no memory for the cache")
        lib.randomx_init_cache(cache, self.key, len(self.key))
        if not self.fast:
            self.cache = cache
            return
        ds = lib.randomx_alloc_dataset(flags | _FLAG_FULL_MEM)
        if not ds:
            lib.randomx_release_cache(cache)
            raise MemoryError("RandomX: no memory for the dataset")
        n = lib.randomx_dataset_item_count()
        parts = max(1, init_threads)
        step = (n + parts - 1) // parts
        ts = [threading.Thread(target=lib.randomx_init_dataset, args=(ds, cache, i * step, min(step, n - i * step)))
              for i in range(parts) if i * step < n]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        lib.randomx_release_cache(cache)             # a fast VM reads the dataset only
        self.dataset = ds

    def free(self):
        lib = _lib()
        if self.dataset:
            lib.randomx_release_dataset(self.dataset)
            self.dataset = None
        if self.cache:
            lib.randomx_release_cache(self.cache)
            self.cache = None


class Vm:
    """One VM. A VM is never shared between threads."""

    def __init__(self, data):
        lib = _lib()
        self.lib, self.data = lib, data
        STORE.hold(data)
        flags = lib.randomx_get_flags() & ~_FLAG_LARGE_PAGES
        if data.fast:
            vm = lib.randomx_create_vm(flags | _FLAG_FULL_MEM, None, data.dataset)
        else:
            vm = lib.randomx_create_vm(flags, data.cache, None)
        if not vm:
            STORE.release(data)
            raise MemoryError("RandomX: could not create a VM")
        self.vm = vm
        self.out = ctypes.create_string_buffer(32)

    def hash(self, data):
        self.lib.randomx_calculate_hash(self.vm, data, len(data), self.out)
        return self.out.raw

    def close(self):
        if self.vm:
            self.lib.randomx_destroy_vm(self.vm)
            self.vm = None
            STORE.release(self.data)


class KeyStore:
    """The key data of a process: at most KEEP_KEYS keys, built once, built in the background on
    request. A key that
    falls out is freed when its last VM is closed."""

    def __init__(self, keep=KEEP_KEYS):
        self.keep = keep
        self.lock = threading.Lock()
        self.items = {}                    # (key, fast) -> KeyData, least recently used first
        self.init_threads = 1

    def _entry(self, key, fast):
        k = (key, fast)
        with self.lock:
            d = self.items.pop(k, None)
            if d is None:
                d = KeyData(key, fast)
                d.users = 1                # the builder holds it until it is built
                d.building = True
                self.items[k] = d
                self._trim()
                return d, True
            self.items[k] = d
            return d, False

    def _trim(self):
        while len(self.items) > self.keep:
            k = next(iter(self.items))
            d = self.items.pop(k)
            d.dead = True
            if d.users == 0:
                d.free()

    def _build(self, d):
        try:
            d.build(self.init_threads)
        except BaseException as e:             # noqa: BLE001  a failed build is told to everybody who waits
            d.error = e
            log.error("RandomX data could not be built: %s", e)
        finally:
            d.ready.set()
            self.release(d)

    def prepare(self, key, fast=False):
        """Start building the data for `key` in the background (no-op when it exists). Returns
        the entry."""
        d, new = self._entry(key, fast)
        if new:
            threading.Thread(target=self._build, args=(d,), daemon=True, name="rx-build").start()
        return d

    def is_ready(self, key, fast=False):
        with self.lock:
            d = self.items.get((key, fast))
        return d is not None and d.ready.is_set() and d.error is None

    def acquire(self, key, fast=False, timeout=None):
        """A counted handle on the data (waits for the build). None when it could not be built or
        came too late."""
        d = self.prepare(key, fast)
        with self.lock:
            d.users += 1
        if not d.ready.wait(timeout) or d.error is not None or d.dead and d.cache is None and d.dataset is None:
            self.release(d)
            return None
        return d

    def hold(self, d):
        with self.lock:
            d.users += 1

    def release(self, d):
        with self.lock:
            d.users -= 1
            if d.users == 0 and d.dead:
                d.free()

    def vm(self, key, fast=False):
        d = self.acquire(key, fast)
        if d is None:
            raise MemoryError("RandomX data is not available")
        try:
            return Vm(d)
        finally:
            self.release(d)

    def clear(self):
        with self.lock:
            for d in self.items.values():
                d.dead = True
                if d.users == 0 and d.ready.is_set():
                    d.free()
            self.items.clear()


STORE = KeyStore()


class Checker:
    """A fixed number of VMs for checking hashes (07 §5, INTERFACE §6): the pool owns this many,
    whatever the number
    of sessions. With the cheap test hash there is no VM and no limit to say."""

    def __init__(self, params, vms=2, store=None):
        self.params = params
        self.n = max(1, int(vms))
        self.store = store or STORE
        self.vms = {}                      # key -> list of Vm
        self.rr = 0
        self.lock = threading.Lock()
        self.count = 0                     # hashes done

    def hash(self, header, height):
        p = self.params
        self.count += 1
        if p.POW_ALGO == POW_TEST:
            return gpow.pow_hash(p, header, height)
        key = gpow.epoch_key(p, height)
        with self.lock:
            row = self.vms.get(key)
            if row is None:
                while len(self.vms) >= self.store.keep:      # the oldest key's VMs go first
                    for v in self.vms.pop(next(iter(self.vms))):
                        v.close()
                row = self.vms[key] = []
            if len(row) < self.n:
                row.append(self.store.vm(key, False))
            self.rr = (self.rr + 1) % len(row)
            return row[self.rr].hash(header)

    def vm_count(self):
        return sum(len(r) for r in self.vms.values())

    def close(self):
        with self.lock:
            for row in self.vms.values():
                for v in row:
                    v.close()
            self.vms.clear()

