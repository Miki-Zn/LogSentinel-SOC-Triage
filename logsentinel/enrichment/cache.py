import json
import sqlite3
import time


class Cache:
    def __init__(self, path, clock=time.time):
        self.clock = clock
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=1)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS reputation(provider TEXT,ip TEXT,at REAL,data TEXT,PRIMARY KEY(provider,ip))"
        )
        self.db.execute("DELETE FROM reputation WHERE at<=?", (clock() - 86400,))
        self.db.commit()

    def get(self, name, ip):
        row = self.db.execute(
            "SELECT at,data FROM reputation WHERE provider=? AND ip=?", (name, ip)
        ).fetchone()
        if row and 0 <= self.clock() - row[0] < 86400:
            return json.loads(row[1])
        return None

    def put(self, name, ip, fields):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO reputation VALUES(?,?,?,?)",
                (name, ip, self.clock(), json.dumps(fields)),
            )

    def close(self):
        self.db.close()
