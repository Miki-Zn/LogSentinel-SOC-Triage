import json
import os
import sqlite3
import stat
import time


def check_owner(info, uid, *, directory=False):
    mode = info.st_mode
    if directory:
        safe = stat.S_ISDIR(mode) and not (mode & 0o022)
    else:
        safe = stat.S_ISREG(mode) and info.st_nlink == 1 and not (mode & 0o7177)
    if not safe or info.st_uid != uid:
        raise PermissionError("Use a private reputation database owned by the current user")


def prepare(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError("Invalid cache file")
    if os.name != "posix":
        return
    if not hasattr(os, "geteuid"):
        raise PermissionError("Cannot verify cache owner")
    uid = os.geteuid()
    check_owner(path.parent.lstat(), uid, directory=True)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            check_owner(sidecar.lstat(), uid)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    except FileExistsError:
        check_owner(path.lstat(), uid)
    else:
        os.close(fd)


class Cache:
    def __init__(self, path, clock=time.time):
        self.clock = clock
        prepare(path)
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
