"""The clock is read here and nowhere else. `now()` is whole seconds for the core, `mono()` is
a monotonic number for deadlines and rates. Tests replace an instance."""
import time


class Clock:
    def __init__(self, offset=0):
        self.offset = offset            # seconds added to the wall clock (rehearsals and tests only)

    def now(self):
        return int(time.time()) + self.offset

    def mono(self):
        return time.monotonic()


class FakeClock(Clock):
    """For tests: moves only when told."""

    def __init__(self, now=1_900_000_000, mono=1000.0):
        super().__init__()
        self._now, self._mono = now, mono

    def now(self):
        return int(self._now)

    def mono(self):
        return self._mono

    def advance(self, seconds):
        self._now += seconds
        self._mono += seconds
