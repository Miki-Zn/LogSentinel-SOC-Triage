"""Bounded local readers for plain text, JSON records/arrays and gzip members."""

import codecs
import gzip
import json
import zlib
from contextlib import contextmanager

MAX_LINE = 65536
SPACE = " \t\r\n"


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError("Invalid JSON number")


DECODER = json.JSONDecoder(object_pairs_hook=pairs, parse_constant=invalid_constant)


class LimitedReader:
    def __init__(self, src, limit):
        self.src, self.left = src, limit

    def read(self, size=MAX_LINE, *, line=False):
        data = (self.src.readline if line else self.src.read)(min(self.left + 1, size))
        self.left -= len(data)
        if self.left < 0:
            raise ValueError("Expanded input exceeds limit")
        return data


@contextmanager
def open_export(path, limit):
    with path.open("rb") as src:
        compressed = src.peek(2)[:2] == b"\x1f\x8b"
        if path.suffix.lower() == ".gz" and not compressed:
            raise ValueError("Missing gzip header")
        if not compressed:
            yield LimitedReader(src, limit), False
            return
        try:
            with gzip.GzipFile(fileobj=src, mode="rb") as unzipped:
                yield LimitedReader(unzipped, limit), True
        except (EOFError, gzip.BadGzipFile, zlib.error) as exc:
            raise ValueError("Unreadable gzip stream") from exc


def array_records(reader, first, line):
    """Incremental top-level array. Track original start lines and element indices."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    buf = decoder.decode(first)
    pos = buf.index("[") + 1
    end = False
    state = "initial"
    index = 0
    while True:
        while pos < len(buf) and buf[pos] in SPACE:
            line += int(buf[pos] == "\n")
            pos += 1
        if pos == len(buf):
            if end:
                if state != "done":
                    raise ValueError("Unclosed array")
                return
            data = reader.read()
            end = not data
            buf = decoder.decode(data, final=end)
            pos = 0
            continue
        if state == "done":
            raise ValueError("Trailing JSON data")
        if buf[pos] == "]" and state in ("initial", "comma"):
            state = "done"
            pos += 1
            continue
        if state == "comma":
            if buf[pos] != ",":
                raise ValueError("Expected comma")
            state = "item"
            pos += 1
            continue
        try:
            row, stop = DECODER.raw_decode(buf, pos)
        except json.JSONDecodeError:
            if end or len(buf) - pos > MAX_LINE:
                raise ValueError("Malformed or oversized JSON item") from None
        else:
            if stop < len(buf) or end:
                raw = buf[pos:stop]
                index += 1
                yield line, index, raw if len(raw.encode()) <= MAX_LINE else None, row
                line += raw.count("\n")
                pos = stop
                state = "comma"
                continue
        if len(buf) - pos > MAX_LINE:
            raise ValueError("Oversized JSON item")
        data = reader.read()
        end = not data
        buf = buf[pos:] + decoder.decode(data, final=end)
        pos = 0


def records(reader, hint=""):
    linewise = hint in (".ndjson", ".jsonl")
    line = 0
    first = True
    while chunk := reader.read(MAX_LINE + 1, line=True):
        line += 1
        if line == 1:
            chunk = chunk.removeprefix(codecs.BOM_UTF8)
        if first and not chunk.strip():
            continue
        if first and not linewise and chunk.lstrip().startswith(b"["):
            yield from array_records(reader, chunk, line)
            return
        if (
            first
            and not linewise
            and (
                chunk.strip() == b"{"
                or (
                    hint == ".json"
                    and chunk.lstrip().startswith(b"{")
                    and not chunk.rstrip().endswith(b"}")
                )
            )
        ):
            # A single indented JSON object. NDJSON must use one object per line.
            chunk += reader.read(MAX_LINE + 1 - len(chunk))
            if len(chunk) > MAX_LINE or reader.read(1):
                raise ValueError("Oversized JSON document")
            yield line, 0, chunk.decode().rstrip("\r\n"), None
            return
        first = False
        if len(chunk) > MAX_LINE:
            while chunk and not chunk.endswith(b"\n"):
                chunk = reader.read(MAX_LINE + 1, line=True)
            yield line, 0, None, None
            continue
        try:
            raw = chunk.decode().rstrip("\r\n")
        except UnicodeDecodeError:
            raw = None
        yield line, 0, raw, None


def object_record(raw, item):
    value = DECODER.decode(raw) if item is None else item
    if not isinstance(value, dict):
        raise ValueError("Expected an object")
    # Reject unpaired escaped surrogates before sending fields to SQLite or a report.
    json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
    return value
