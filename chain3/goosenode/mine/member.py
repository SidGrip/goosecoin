"""PoolMember: a node that mines for a pool, without sockets (brief, "A node that mines for a
pool").

The network part asks `actions(now)` what to send, sends it, and gives the pool's answer to
`answer(action, reply,
now)`. The member holds a sign-in that the wallet signed (INTERFACE §5 `/local/pool`); the node
never signs.
What the pool sends is checked before any work is spent on it: a header of 194 bytes, whose
`prev` is the node's own tip
or one block ahead of it, a target that the node's own header chain demands for that parent when
it knows the parent,
and a share target that is not harder than the pool's rule allows (07 §6, INTERFACE §4: share =
1/64 of the work)."""
import logging
import struct

from .corereads import knows_parent, next_target

log = logging.getLogger("goosenode.mine")

REFRESH_SECONDS = 15            # new work this often, and at once when the node's own tip changes
EXPIRY_WARNING = 2 * 3600       # the sign-in is within this long of its expiry: the wallet should sign a new one
RETRY_SECONDS = 5
INFLIGHT_SECONDS = 30
SHARES_PER_SECOND = 8           # below the 10 a second that the pool checks for a session (PS-2)
QUEUE_MAX = 64
AHEAD_SECONDS = 20              # work on a parent the node does not know is mined for this long
BEHIND_SECONDS = 120            # a pool whose work is behind our tip for this long is reported
LOW_SHARES_ALARM = 3            # the pool called this many valid shares low in a row


class PoolMember:
    def __init__(self, params, miner, core, fallback_alone=False, ready=None):
        self.params, self.miner, self.core = params, miner, core
        self._ready = ready or core.ready
        self.ahead = None                     # (parent id, since, race): work on a parent the node does not know
        self.fallback_alone = bool(fallback_alone)
        self.signin = None
        self.mode = "pool"                    # "pool", or "alone" after an alarm when the operator set that
        self.session = None
        self.until = 0
        self.job = None
        self.last_work = None
        self.tip_seen = None
        self.want_work = True
        self.retry_at = 0
        self.inflight = {}
        self.queue = []
        self.sent_sec, self.sent_n = -1, 0
        self.behind_since = None
        self.low_run = 0
        self.alarms = []
        self.shares_sent = 0
        self.shares_ok = 0
        self.blocks = 0

    # ------------------------------------------------------------------ the sign-in
    def set_signin(self, addr, pk, expiry, sig):
        """What the wallet signed (the fields of `/pool/hello`)."""
        self.signin = {"addr": bytes(addr), "pk": bytes(pk), "expiry": int(expiry), "sig": bytes(sig)}
        self.session = None
        self.retry_at = 0
        self.inflight.pop("hello", None)
        if self.mode == "alone" and not self.alarms:
            self.mode = "pool"

    def signin_expiring(self, now):
        """True when the wallet should sign a new sign-in: none is held, or it is within 2 hours
        of its expiry."""
        return self.signin is None or self.signin["expiry"] - now <= EXPIRY_WARNING

    # ------------------------------------------------------------------ alarms
    def _alarm(self, kind, text, fallback=True):
        """Report the pool and stop its work (also when the alarm is already listed: no stale job is kept). A fault
        of the pool sends the node mining alone if the operator set that; a passing condition (`fallback` False)
        does not."""
        self.miner.clear_job()
        self.job = None
        if fallback and self.fallback_alone:
            self.mode = "alone"
        for a in self.alarms:
            if a["kind"] == kind:
                return
        self.alarms.append({"kind": kind, "text": text})
        del self.alarms[:-16]
        (log.error if fallback else log.warning)("pool alarm %s: %s", kind, text)

    def _over(self, *kinds):
        """Alarms that are listed only while their condition lasts: it is over."""
        over = [a["kind"] for a in self.alarms if a["kind"] in kinds]
        if over:
            self.alarms = [a for a in self.alarms if a["kind"] not in kinds]
            log.info("pool alarm over: %s", ", ".join(over))

    def clear_alarms(self):
        self.alarms = []
        if self.mode == "alone":
            self.mode = "pool"
            self.want_work = True

    # ------------------------------------------------------------------ what to send
    def actions(self, now):
        if self.mode != "pool" or self.signin is None:
            return []
        self._collect(now)
        out = []
        if not self._ready(now):                          # the node is not in step: no work (P-3)
            if self.job is not None:
                self.miner.clear_job()
                self.job = None
                self.want_work = True
            self.queue = []
            return out
        self._check_ahead(now)
        if self.mode != "pool":
            return out
        if self.signin["expiry"] <= now:
            return out
        if self.session is None or now >= self.until:
            self.session = None
            if now >= self.retry_at and self._free("hello", now):
                out.append(("hello", dict(self.signin)))
            return out
        sec = int(now)
        if self.sent_sec != sec:
            self.sent_sec, self.sent_n = sec, 0
        while self.queue and self.sent_n < SHARES_PER_SECOND:
            job, nonce = self.queue.pop(0)
            if job != self.job:                           # nothing is handed in for an old job (M10)
                continue
            self.sent_n += 1
            self.shares_sent += 1
            out.append(("share", self.session, job, nonce))
        if self._work_due(now) and self._free("work", now):
            out.append(("work", self.session))
        return out

    def _check_ahead(self, now):
        """Work on a parent the node does not know is mined for at most AHEAD_SECONDS."""
        if self.ahead is None or self.job is None:
            return
        parent, since, race = self.ahead
        if knows_parent(self.core, parent):
            self.ahead = None
        elif now - since >= AHEAD_SECONDS:
            self.ahead = None
            # in a race the parent is a block of our tip's height that our node keeps no copy of (07 §2: no more work
            # than the tip): it waits for the next block, not a fault of the pool
            self._alarm("pool_ahead", "the node has not learned the parent of the pool's work in 20 seconds",
                        fallback=not race)

    def _free(self, kind, now):
        t = self.inflight.get(kind)
        if t is not None and now - t < INFLIGHT_SECONDS:
            return False
        self.inflight[kind] = now
        return True

    def _work_due(self, now):
        if now < self.retry_at:
            return False
        return (self.job is None or self.want_work or self.core.tip.id != self.tip_seen
                or self.last_work is None or now - self.last_work >= REFRESH_SECONDS)

    def _collect(self, now):
        for job_id, nonce, _h, _is_block in self.miner.poll():
            if len(self.queue) < QUEUE_MAX:
                self.queue.append((job_id, nonce))

    # ------------------------------------------------------------------ what came back
    def answer(self, action, reply, now):
        kind = action[0]
        self.inflight.pop(kind if kind != "share" else "_", None)
        if not isinstance(reply, dict):
            self.retry_at = now + RETRY_SECONDS
            return
        ok, err = reply.get("ok"), reply.get("error")
        if kind == "hello":
            if ok:
                self.session, self.until = reply.get("session"), int(reply.get("until", 0))
                self.want_work = True
            else:
                self.retry_at = now + (60 if err in ("too_many", "busy") else RETRY_SECONDS * 6)
                if err in ("not_allowed", "bad_request"):
                    self._alarm("signin", f"the pool does not take our sign-in: {err}")
        elif kind == "work":
            if ok:
                self._take_work(reply, now)
            elif err == "no_session":
                self.session = None
            else:
                self.retry_at = now + RETRY_SECONDS
        elif kind == "share":
            if ok:
                self.low_run = 0
                self.shares_ok += 1
                self.blocks += 1 if reply.get("block") else 0
            elif err == "old_job":
                self.want_work = True
            elif err == "no_session":
                self.session = None
            elif err == "low_share":
                self.low_run += 1                  # the miner checked it against the share target it was given
                if self.low_run >= LOW_SHARES_ALARM:
                    self._alarm("pool_low_share", "the pool calls shares low that meet the share target it sent")
            elif err == "too_many":
                self.retry_at = max(self.retry_at, now + 1)

    def _take_work(self, r, now):
        v = self.check_work(r, now)
        if v == "far":
            # our node is behind the pool (just after a restart, while it catches up): no work until it has caught
            # up; listed while it lasts, and not a fault of the pool
            self._alarm("pool_work", "the work is more than one block ahead of our tip", fallback=False)
            self.retry_at = now + RETRY_SECONDS
            return
        if v == "stale":
            self.tip_seen = None
            if self.behind_since is None:
                self.behind_since = now
            elif now - self.behind_since >= BEHIND_SECONDS:
                self._alarm("pool_behind", "the pool's work has been behind our chain for a long time")
            self.retry_at = now + RETRY_SECONDS
            return
        if v is not None:
            self._alarm("pool_work", v)
            return
        self.behind_since = None
        self._over("pool_work", "pool_behind")
        prev = bytes(r["header"][10:42])
        if knows_parent(self.core, prev):
            self.ahead = None
            self._over("pool_ahead")
        elif self.ahead is None or self.ahead[0] != prev:
            race = struct.unpack_from("<Q", r["header"], 2)[0] == self.core.tip.height + 1
            self.ahead = (prev, now, race)
        self.job, self.last_work, self.want_work = r["job"], now, False
        self.tip_seen = self.core.tip.id
        self.queue = [q for q in self.queue if q[0] == self.job]
        self.miner.set_job(r["job"], r["header"], int.from_bytes(r["target"], "big"),
                           int.from_bytes(r["share_target"], "big"))

    def check_work(self, r, now=None):
        """None when the work may be mined; "stale" when the pool is a block or more behind our
        tip; "far" when it is more than one block ahead of our tip (our node is behind); else the
        sentence that says what is wrong with it. Work on a block at our tip's height other than
        our tip (two blocks found at once, the pool saw the other first) is taken: a race, not a
        fault (fix round of 2026-12-01)."""
        p, core = self.params, self.core
        h, t, s, ht, job = r.get("header"), r.get("target"), r.get("share_target"), r.get("height"), r.get("job")
        if not isinstance(h, (bytes, bytearray)) or len(h) != 194:
            return "the header is not 194 bytes"
        if not (isinstance(t, (bytes, bytearray)) and len(t) == 32 and isinstance(s, (bytes, bytearray))
                and len(s) == 32) or not isinstance(job, str) or not job:
            return "target, share target or job have the wrong form"
        height, prev = struct.unpack_from("<Q", h, 2)[0], bytes(h[10:42])
        if ht != height:
            return "the height does not match the header"
        if bytes(h[50:82]) != bytes(t):
            return "the target does not match the header"
        target, share = int.from_bytes(t, "big"), int.from_bytes(s, "big")
        if not 1 <= target <= p.POW_LIMIT:
            return "the target is outside 1 to POW_LIMIT"
        rule = min(p.POW_LIMIT, target * 64)
        if share < rule or share < target or share > p.POW_LIMIT:
            return "the share target is harder than the rule of the pool allows"
        tip = core.tip
        if height <= tip.height:
            return "stale"
        if height == tip.height + 1:
            pass                                          # on our tip, or on another block of its height (a race:
                                                          # the pool saw the other first); a parent the node does
                                                          # not know is mined for at most AHEAD_SECONDS
        elif height == tip.height + 2:
            pass                                          # one block ahead of us: its parent may not be known to us
        else:
            return "far"
        if knows_parent(core, prev):                      # the parent is known: the target is what we compute
            if struct.unpack_from("<Q", core.header(prev), 2)[0] + 1 != height:
                return "the height does not follow its parent"
            want = next_target(core, prev)
            if want is not None and want != target:
                return "the target is not the one our header chain demands"
        return None

    def status(self, now):
        return {"mode": self.mode, "session": self.session, "job": self.job, "alarms": list(self.alarms),
                "signin_expiring": self.signin_expiring(now), "shares": self.shares_sent, "accepted": self.shares_ok,
                "blocks": self.blocks}
