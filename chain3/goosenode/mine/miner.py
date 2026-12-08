"""The miner: threads that look for nonces (brief, "The miner"). It knows nothing of pools, peers
or the core.

`set_job(job_id, header, target, share_target=None)`: 194 bytes with any nonce; only the last 8
bytes change (01 §5).
A new job replaces the old one at once: a thread looks at the job after every hash and so drops
the old header
within one hash (a RandomX light hash is some milliseconds; the test hash microseconds).
`poll()` gives what was found since the last call: (job_id, nonce, hash, is_block), for every
hash that meets the
share target (the target when none was given)."""
import hashlib
import logging
import secrets
import struct
import threading
import time
from collections import deque

from goose3 import pow as gpow
from goose3.params import POW_TEST

from . import rx

log = logging.getLogger("goosenode.mine")

MASK = (1 << 64) - 1
PREFETCH_BLOCKS = 64            # this close to the end of an epoch the data of the next key is built in the background
RATE_WINDOW = 60.0


class _Job:
    __slots__ = ("job_id", "base", "height", "target", "share", "key")

    def __init__(self, job_id, base, height, target, share, key):
        self.job_id, self.base, self.height, self.target, self.share, self.key = job_id, base, height, target, share, key


def _as_int(t):
    if isinstance(t, int):
        return t
    return int.from_bytes(bytes(t), "big")


class _Worker(threading.Thread):
    def __init__(self, miner, index):
        super().__init__(daemon=True, name=f"miner-{index}")
        self.miner, self.index = miner, index
        self.retire = False
        self.died = False
        self.hashes = 0
        self.marks = deque()                       # (monotonic, cumulative hashes), about two a second
        self.vm = None
        self.vm_key = None
        self.data = None

    # -- the hash function of the job's key
    def _hasher(self, job):
        m = self.miner
        if m.params.POW_ALGO == POW_TEST:
            pre = m.params.prefix("pow-test")
            sha = hashlib.sha3_256
            return lambda msg: sha(pre + msg).digest()
        if self.vm_key != job.key:
            self._drop_vm()
            self.vm = rx.STORE.vm(job.key, m.fast)
            self.vm_key = job.key
        return self.vm.hash

    def _drop_vm(self):
        if self.vm is not None:
            self.vm.close()
            self.vm = None
            self.vm_key = None

    def run(self):
        m = self.miner
        try:
            self._loop(m)
        except Exception as e:                      # noqa: BLE001  a thread that dies is replaced by the supervisor
            self.died = True
            m._fault(e)
        finally:
            try:
                self._drop_vm()
            except Exception:                       # noqa: BLE001
                pass

    def _loop(self, m):
        pack = struct.Struct("<Q").pack
        last_mark = 0.0
        while not m._stop and not self.retire:
            job = m._cur
            if job is None:
                m._wake.wait(0.05)
                continue
            m._fault_hook(self)
            h = self._hasher(job)
            nonce = m._rng_bits()
            base, target, share = job.base, job.target, job.share
            n = 0
            while m._cur is job and not self.retire and not m._stop:
                digest = h(base + pack(nonce))
                n += 1
                v = int.from_bytes(digest, "big")
                if v <= share:
                    m._found.append((job.job_id, nonce, digest, v <= target))
                nonce = (nonce + 1) & MASK
                if not n & 15:
                    self.hashes += 16
                    now = time.monotonic()
                    if now - last_mark >= 0.5:
                        last_mark = now
                        self.marks.append((now, self.hashes))
                        while len(self.marks) > 2 and self.marks[1][0] < now - RATE_WINDOW:
                            self.marks.popleft()
            self.hashes += n & 15
            self.marks.append((time.monotonic(), self.hashes))


class Miner:
    def __init__(self, params, threads=1, fast=False, rng_bits=None):
        """`fast`: RandomX fast mode (a dataset of about 2 GiB instead of a cache of 256 MiB).
        `rng_bits` is for
        tests: a function that gives 64 random bits."""
        self.params = params
        self.fast = bool(fast)
        self._rng = rng_bits or (lambda: secrets.randbits(64))
        self._lock = threading.Lock()
        self._cur = None                 # the job the threads work on
        self._pending = None             # the newest job, waiting for the data of its key
        self._found = deque(maxlen=100_000)
        self._workers = []
        self._wake = threading.Event()
        self._stop = False
        self._logged = set()
        self._want = 0
        self._serial = 0
        self.faults = 0
        self._fault_hook = lambda worker: None            # tests: a place to let a thread fail
        self._sup = threading.Thread(target=self._supervise, daemon=True, name="miner-supervisor")
        self.set_threads(threads)
        self._sup.start()

    def _rng_bits(self):
        return self._rng() & MASK

    # ------------------------------------------------------------------ jobs
    def set_job(self, job_id, header, target, share_target=None):
        if not isinstance(header, (bytes, bytearray)) or len(header) != 194:
            raise ValueError("a header is 194 bytes")
        t = _as_int(target)
        s = t if share_target is None else _as_int(share_target)
        height = struct.unpack_from("<Q", header, 2)[0]
        key = None if self.params.POW_ALGO == POW_TEST else gpow.epoch_key(self.params, height)
        job = _Job(job_id, bytes(header[:186]), height, t, s, key)
        if key is not None:
            self._prefetch(height)
            if not rx.STORE.is_ready(key, self.fast):
                with self._lock:
                    self._pending = job
                rx.STORE.prepare(key, self.fast)
                threading.Thread(target=self._when_ready, args=(job,), daemon=True, name="miner-key").start()
                return                                  # the old job (the old key) goes on until the data is there
        with self._lock:
            self._pending = None
            self._cur = job
        self._wake.set()

    def _when_ready(self, job):
        d = rx.STORE.acquire(job.key, self.fast)
        if d is not None:
            rx.STORE.release(d)
        with self._lock:
            if self._pending is job:
                self._pending = None
                if d is not None:
                    self._cur = job
        self._wake.set()

    def _prefetch(self, height):
        eb = self.params.EPOCH_BLOCKS
        if height % eb >= eb - PREFETCH_BLOCKS:
            rx.STORE.prepare(gpow.epoch_key(self.params, height + eb), self.fast)

    def clear_job(self):
        """No work: the threads idle (a node that is not ready builds no blocks)."""
        with self._lock:
            self._pending = None
            self._cur = None

    def poll(self):
        out = []
        while True:
            try:
                out.append(self._found.popleft())
            except IndexError:
                return out

    # ------------------------------------------------------------------ threads
    def set_threads(self, n):
        n = max(0, int(n))
        with self._lock:
            self._want = n
            self._fix()

    def _fix(self):
        """Called with the lock held: dead threads go, missing ones are started (a dead thread is
        replaced)."""
        self._workers = [w for w in self._workers if w.is_alive()]
        live = [w for w in self._workers if not w.retire]
        while len(live) > self._want:
            live.pop().retire = True
        while len(live) < self._want and not self._stop:
            w = _Worker(self, self._serial)
            self._serial += 1
            self._workers.append(w)
            live.append(w)
            w.start()

    def _fault(self, e):
        self.faults += 1
        key = (type(e).__name__, str(e)[:80])
        if key not in self._logged:                       # a fault is logged once
            self._logged.add(key)
            log.error("a mining thread died: %s: %s", type(e).__name__, e)

    def _supervise(self):
        while not self._stop:
            time.sleep(0.1)
            with self._lock:
                if not self._stop:
                    self._fix()

    def threads(self):
        return sum(1 for w in self._workers if w.is_alive() and not w.retire)

    def hashrate(self):
        """Hashes a second over the last minute."""
        now = time.monotonic()
        total = 0.0
        for w in list(self._workers):
            marks = list(w.marks)
            if len(marks) < 2:
                continue
            old = marks[0]
            for mk in marks:
                if mk[0] >= now - RATE_WINDOW:
                    break
                old = mk
            new = marks[-1]
            dt = new[0] - old[0]
            if dt > 0:
                total += (new[1] - old[1]) / dt
        return total

    def stop(self):
        self._stop = True
        self._wake.set()
        for w in list(self._workers):
            w.retire = True
        for w in list(self._workers):
            if w.is_alive():
                w.join(2)
        self._sup.join(1)
