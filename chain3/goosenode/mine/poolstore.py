"""What the pool keeps on disk (brief PP-5): the window of the last accepted shares and the count
of blocks found, in a
`sqlite3` file of the pool's own. Every accepted share is one committed transaction, so a kill at
any moment loses at
most the share being handed in (WAL, `synchronous=NORMAL`: a killed process loses nothing that
was committed; only a
loss of power can take the last few commits, never corrupt the file)."""
import os
import sqlite3

from goose3.errors import NodeFault

DB_NAME = "pool.sqlite3"
SCHEMA = 1

_SQL = """
CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE shares (seq INTEGER PRIMARY KEY AUTOINCREMENT, addr BLOB NOT NULL, t INTEGER NOT NULL);
"""


class PoolStore:
    def __init__(self, data_dir, chain_id, window):
        self.window = int(window)
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, DB_NAME)
        fresh = not os.path.exists(self.path)
        try:
            self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            if fresh or not self._has_meta():
                self.db.executescript("BEGIN;" + _SQL + "COMMIT;")
                self._put("schema", str(SCHEMA).encode())
                self._put("chain_id", chain_id)
                self._put("blocks", b"0")
            elif self._get("chain_id") != chain_id or self._get("schema") != str(SCHEMA).encode():
                raise NodeFault("the pool's file belongs to another chain or another schema")
        except sqlite3.DatabaseError as e:
            raise NodeFault(f"the pool's file cannot be read: {e}") from None

    def _has_meta(self):
        r = self.db.execute("SELECT name FROM sqlite_master WHERE name='meta'").fetchone()
        return r is not None

    def _get(self, k):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return None if r is None else bytes(r[0])

    def _put(self, k, v):
        self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", (k, v))

    def load(self):
        """([(seq, addr)] oldest first, blocks found)."""
        rows = self.db.execute("SELECT seq, addr FROM shares ORDER BY seq DESC LIMIT ?", (self.window,)).fetchall()
        return [(r[0], bytes(r[1])) for r in reversed(rows)], int(self._get("blocks") or b"0")

    def add_share(self, addr, t, block=False):
        """One transaction: the share in, what fell out of the window gone. Returns its sequence
        number."""
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            cur = db.execute("INSERT INTO shares(addr, t) VALUES (?, ?)", (addr, int(t)))
            seq = cur.lastrowid
            db.execute("DELETE FROM shares WHERE seq <= ?", (seq - self.window,))
            if block:
                self._put("blocks", str(int(self._get("blocks") or b"0") + 1).encode())
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return seq

    def add_block(self):
        n = int(self._get("blocks") or b"0") + 1
        self._put("blocks", str(n).encode())
        return n

    def check(self):
        return self.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    def close(self):
        try:
            self.db.close()
        except sqlite3.Error:
            pass
