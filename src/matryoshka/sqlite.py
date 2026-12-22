"""sqlite databases, first pass.

every app ships one, every forensic image has fifty. opening
an untrusted db with sqlite3 means trusting its parser and
whatever triggers/views do on read; this reads the file format
myself instead: 100-byte header, btree pages, records with
overflow reassembly, schema from page 1, row counts by walking
table btrees, freelist/freeblock accounting (deleted rows
leave exactly that behind), and the -wal sibling if there is
one. cell text is sampled for urls/hosts and secret-shaped
values, redacted -- row contents are not dumped, this is
triage, not exfiltration.

not a recovery tool: free pages are counted, not carved.
without-rowid tables are listed, their index-btree rows are
not counted. encrypted (sqlcipher) files just look like
garbage and get said so.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

MAX_PAGES_WALKED = 200000
MAX_CELLS_SAMPLED = 5000
MAX_FILE = 1024 * 1024 * 1024

_SENSITIVE_COL = re.compile(
    r"(?i)pass(word|wd)?|token|secret|cookie|session|api[_-]?key|"
    r"private[_-]?key|credential|auth")
_URL_RX = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*)"
                     r"(?::\d+)?(?:/[^\s\"'<>]*)?")
_EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@"
                       r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_RX = re.compile(
    r"(?i)\b(api[_-]?key|secret|access[_-]?token|password|"
    r"passwd|bearer)\b\s*[:= ]\s*[\"']?([A-Za-z0-9_./+=-]{8,})")


class SqliteError(Exception):
    pass


def _varint(data, pos):
    result = 0
    for i in range(9):
        if pos + i >= len(data):
            raise SqliteError("varint past end of page")
        byte = data[pos + i]
        if i == 8:
            result = (result << 8) | byte
            return result, pos + 9
        result = (result << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return result, pos + i + 1
    raise SqliteError("bad varint")          # unreachable


class _Db:
    def __init__(self, blob, wal_pages=None):
        # wal frames overlay the main file: newest frame for a
        # page wins, and page 1 in the wal carries the live
        # header. without this a wal-mode db looks empty.
        self.wal_pages = wal_pages or {}
        if 1 in self.wal_pages and len(self.wal_pages[1]) >= 100:
            blob = self.wal_pages[1][:100] + blob[100:]
        if len(blob) < 100 or blob[:16] != b"SQLite format 3\0":
            raise SqliteError(
                "no sqlite header magic (not a db, or "
                "sqlcipher-encrypted)")
        if len(blob) > MAX_FILE:
            raise SqliteError("file over 1gb cap")
        self.blob = blob
        u16 = lambda off: struct.unpack_from(">H", blob, off)[0]
        u32 = lambda off: struct.unpack_from(">I", blob, off)[0]
        self.page_size = u16(16) or 65536
        if self.page_size == 1:
            self.page_size = 65536
        if self.page_size < 512 or \
                self.page_size & (self.page_size - 1):
            raise SqliteError(
                f"implausible page size {self.page_size}")
        self.write_version = blob[18]
        self.read_version = blob[19]
        self.reserved = blob[20]
        self.change_counter = u32(24)
        self.size_pages = u32(28)
        self.freelist_trunk = u32(32)
        self.freelist_count = u32(36)
        self.schema_cookie = u32(40)
        self.schema_format = u32(44)
        self.largest_root = u32(52)
        self.encoding_id = u32(56)
        self.encoding = {1: "utf-8", 2: "utf-16le",
                         3: "utf-16be"}.get(self.encoding_id,
                                            str(self.encoding_id))
        self.user_version = u32(60)
        self.incremental_vacuum = u32(64)
        self.application_id = u32(68)
        self.sqlite_version = u32(96)
        self.pages_in_file = max(
            len(blob) // self.page_size,
            max(self.wal_pages, default=0))
        self.usable = self.page_size - self.reserved
        self.warnings = []
        if self.size_pages and \
                self.size_pages != self.pages_in_file:
            self.warnings.append(
                f"header says {self.size_pages} pages, file "
                f"holds {self.pages_in_file} (truncated, or "
                "wal not checkpointed)")

    def page(self, number):
        if number in self.wal_pages:
            return self.wal_pages[number]
        if number < 1 or number > self.pages_in_file:
            return None
        start = (number - 1) * self.page_size
        return self.blob[start:start + self.page_size]

    def _overflow(self, first_page, needed):
        out = bytearray()
        page_no, seen = first_page, set()
        while needed > 0 and page_no and page_no not in seen:
            seen.add(page_no)
            page = self.page(page_no)
            if page is None or len(page) < 4:
                self.warnings.append(
                    f"overflow page {page_no} missing")
                break
            nxt, = struct.unpack_from(">I", page, 0)
            take = min(needed, self.usable - 4)
            out += page[4:4 + take]
            needed -= take
            page_no = nxt
        return bytes(out)

    def _payload(self, page, pos, payload_len, is_table):
        if is_table:
            max_local = self.usable - 35
        else:
            max_local = ((self.usable - 12) * 64 // 255) - 23
        if payload_len <= max_local:
            return page[pos:pos + payload_len], \
                pos + payload_len
        min_local = ((self.usable - 12) * 32 // 255) - 23
        local = min_local + (payload_len - min_local) % \
            (self.usable - 4)
        if local > max_local:
            local = min_local
        data = bytearray(page[pos:pos + local])
        overflow_at = pos + local
        if overflow_at + 4 <= len(page):
            first, = struct.unpack_from(">I", page, overflow_at)
            data += self._overflow(first, payload_len - local)
        return bytes(data), overflow_at + 4

    def _record(self, payload):
        if not payload:
            return []
        try:
            header_len, pos = _varint(payload, 0)
        except SqliteError:
            return []
        if header_len > len(payload):
            return []
        serials = []
        while pos < header_len:
            try:
                serial, pos = _varint(payload, pos)
            except SqliteError:
                return []
            serials.append(serial)
        values, pos = [], header_len
        for serial in serials:
            if serial == 0:
                values.append(None)
            elif serial in (1, 2, 3, 4, 5, 6):
                size = (1, 2, 3, 4, 6, 8)[serial - 1]
                raw = payload[pos:pos + size]
                values.append(int.from_bytes(
                    raw, "big", signed=True) if raw else None)
                pos += size
            elif serial == 7:
                raw = payload[pos:pos + 8]
                values.append(struct.unpack(">d", raw)[0]
                              if len(raw) == 8 else None)
                pos += 8
            elif serial == 8:
                values.append(0)
            elif serial == 9:
                values.append(1)
            elif serial >= 12:
                size = (serial - 12) // 2
                raw = payload[pos:pos + size]
                if serial % 2 == 1:
                    codec = self.encoding if \
                        self.encoding.startswith("utf") \
                        else "utf-8"
                    values.append(raw.decode(codec, "replace"))
                else:
                    values.append(raw)
                pos += size
            else:
                values.append(None)
        return values

    def walk_table(self, root, sample_budget):
        """-> (row_count, sampled_records, pages_visited)"""
        rows, samples, visited = 0, [], 0
        stack, seen = [root], set()
        while stack and visited < MAX_PAGES_WALKED:
            number = stack.pop()
            if number in seen or number < 1:
                continue
            seen.add(number)
            page = self.page(number)
            if page is None:
                self.warnings.append(f"page {number} missing")
                continue
            visited += 1
            offset = 100 if number == 1 else 0
            if offset >= len(page):
                continue
            ptype = page[offset]
            if ptype not in (0x02, 0x05, 0x0A, 0x0D):
                continue
            header_size = 12 if ptype in (0x02, 0x05) else 8
            if offset + header_size > len(page):
                continue
            ncells, = struct.unpack_from(">H", page, offset + 3)
            ptrs_at = offset + header_size
            for i in range(ncells):
                if ptrs_at + 2 * i + 2 > len(page):
                    break
                cell_at, = struct.unpack_from(
                    ">H", page, ptrs_at + 2 * i)
                if cell_at >= len(page):
                    continue
                try:
                    if ptype == 0x05:       # interior table
                        child, = struct.unpack_from(
                            ">I", page, cell_at)
                        stack.append(child)
                    elif ptype == 0x0D:     # leaf table
                        payload_len, pos = _varint(page, cell_at)
                        _rowid, pos = _varint(page, pos)
                        rows += 1
                        if sample_budget[0] > 0:
                            sample_budget[0] -= 1
                            payload, _ = self._payload(
                                page, pos, payload_len, True)
                            samples.append(
                                self._record(payload))
                    elif ptype == 0x02:     # interior index
                        child, = struct.unpack_from(
                            ">I", page, cell_at)
                        stack.append(child)
                    else:                   # leaf index
                        rows += 1
                except (SqliteError, struct.error):
                    self.warnings.append(
                        f"bad cell on page {number}")
                    break
            if ptype in (0x02, 0x05):
                rightmost, = struct.unpack_from(
                    ">I", page, offset + 8)
                if rightmost:
                    stack.append(rightmost)
        return rows, samples, visited

    def page_stats(self):
        counts = {"interior_table": 0, "leaf_table": 0,
                  "interior_index": 0, "leaf_index": 0,
                  "overflow_or_other": 0}
        freeblocks = fragmented = 0
        names = {0x05: "interior_table", 0x0D: "leaf_table",
                 0x02: "interior_index", 0x0A: "leaf_index"}
        for number in range(1, self.pages_in_file + 1):
            page = self.page(number)
            offset = 100 if number == 1 else 0
            if page is None or offset + 8 > len(page):
                counts["overflow_or_other"] += 1
                continue
            kind = names.get(page[offset])
            if kind is None:
                counts["overflow_or_other"] += 1
                continue
            counts[kind] += 1
            fb, = struct.unpack_from(">H", page, offset + 1)
            if fb:
                freeblocks += 1
            fragmented += page[offset + 7]
        return counts, freeblocks, fragmented


def _columns(sql):
    if not sql:
        return []
    start = sql.find("(")
    if start < 0:
        return []
    depth, in_str, end = 0, None, None
    for i in range(start, len(sql)):
        ch = sql[i]
        if in_str:
            if ch == in_str:
                in_str = None
            continue
        if ch in "'\"`":
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = i
                break
    if end is None:
        return []
    body = sql[start + 1:end]
    parts, depth, in_str, cur = [], 0, None, ""
    for ch in body:
        if in_str:
            cur += ch
            if ch == in_str:
                in_str = None
            continue
        if ch in "'\"`":
            in_str = ch
            cur += ch
        elif ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    columns = []
    for part in parts:
        tokens = part.strip().split()
        if not tokens:
            continue
        first = tokens[0].strip('"`[]')
        if first.upper() in ("PRIMARY", "FOREIGN", "UNIQUE",
                             "CHECK", "CONSTRAINT", "KEY"):
            continue
        columns.append(first)
    return columns


def _wal_info(path):
    wal = Path(str(path) + "-wal")
    if not wal.exists():
        return None, {}
    blob = wal.read_bytes()
    info = {"size": len(blob), "frames": 0, "commits": 0,
            "pages_touched": 0}
    if len(blob) < 32:
        info["error"] = "wal too short"
        return info, {}
    magic, fmt, page_size, checkpoint = struct.unpack_from(
        ">IIII", blob, 0)
    info.update({"magic": hex(magic), "format": fmt,
                 "page_size": page_size,
                 "checkpoint_sequence": checkpoint})
    if magic not in (0x377F0682, 0x377F0683):
        info["error"] = "bad wal magic"
        return info, {}
    frame_size = 24 + page_size
    pages = {}
    pos = 32
    while pos + frame_size <= len(blob):
        page_no, commit_size = struct.unpack_from(">II", blob, pos)
        info["frames"] += 1
        if commit_size:
            info["commits"] += 1
        # later frame for the same page is newer, it wins.
        # salt/checksum validation is not done, said in note.
        pages[page_no] = blob[pos + 24:pos + frame_size]
        pos += frame_size
    info["pages_touched"] = len(pages)
    info["trailing_bytes"] = len(blob) - pos
    return info, pages


def analyze_sqlite(path, limit=100):
    p = Path(path)
    wal, wal_pages = _wal_info(p)
    result = parse_sqlite(p.read_bytes(), p.name, limit=limit,
                          wal_pages=wal_pages)
    if wal:
        result["wal"] = wal
        if wal.get("frames"):
            result["findings"].append({
                "severity": "medium",
                "kind": "wal-not-checkpointed",
                "detail": f"{wal['frames']} wal frames "
                          f"({wal['commits']} commits) not in "
                          "the main file yet, newest data "
                          "lives there"})
    journal = Path(str(p) + "-journal")
    if journal.exists():
        result["journal_present"] = True
        result["findings"].append({
            "severity": "low", "kind": "hot-journal",
            "detail": "-journal file present, a transaction "
                      "was in flight or crashed"})
    return result


def parse_sqlite(blob, name="app.db", limit=100, wal_pages=None):
    db = _Db(blob, wal_pages=wal_pages)
    budget = [MAX_CELLS_SAMPLED]
    _rows, schema_records, _visited = db.walk_table(
        1, [100000])   # schema is not sampled, it is the map
    schema = []
    for rec in schema_records:
        if len(rec) < 5:
            continue
        stype, sname, tbl_name, rootpage, sql = rec[:5]
        schema.append({
            "type": stype, "name": sname, "table": tbl_name,
            "rootpage": rootpage if isinstance(rootpage, int)
            else 0,
            "sql": sql if isinstance(sql, str) else None,
        })
    findings = []
    def find(sev, kind, detail):
        findings.append({"severity": sev, "kind": kind,
                         "detail": detail})
    tables, views, indexes, triggers = [], [], [], []
    hosts, secrets = {}, []
    email_count = url_count = 0
    total_rows = 0
    for entry in schema:
        if entry["type"] == "view":
            views.append(entry["name"])
            continue
        if entry["type"] == "index":
            indexes.append({"name": entry["name"],
                            "table": entry["table"]})
            continue
        if entry["type"] == "trigger":
            triggers.append({"name": entry["name"],
                             "table": entry["table"]})
            continue
        if entry["type"] != "table":
            continue
        sql = entry["sql"] or ""
        without_rowid = "WITHOUT ROWID" in sql.upper()
        columns = _columns(sql)
        sensitive = [c for c in columns
                     if _SENSITIVE_COL.search(c)]
        rows, samples, _v = (None, [], 0)
        if entry["rootpage"] and not without_rowid:
            rows, samples, _v = db.walk_table(
                entry["rootpage"], budget)
            total_rows += rows or 0
        for rec in samples:
            for value in rec:
                if not isinstance(value, str):
                    continue
                for m in _URL_RX.finditer(value):
                    url_count += 1
                    host = m.group(1).lower()
                    hosts[host] = hosts.get(host, 0) + 1
                email_count += len(_EMAIL_RX.findall(value))
                for m in _SECRET_RX.finditer(value):
                    v = m.group(2)
                    secrets.append(
                        f"{entry['name']}: "
                        f"{m.group(1).lower()}: {v[:4]}…"
                        f"({len(v)} chars)")
        tables.append({
            "name": entry["name"],
            "rootpage": entry["rootpage"],
            "rows": rows,
            "columns": columns,
            "sensitive_columns": sensitive,
            "without_rowid": without_rowid,
            "strict": bool(re.search(r"\)\s*STRICT", sql,
                                     re.I)),
            "sql": sql[:500] if sql else None,
        })
        if sensitive:
            find("medium", "sensitive-columns",
                 f"{entry['name']}: {', '.join(sensitive)}")
    tables.sort(key=lambda t: -(t["rows"] or 0))
    page_counts, freeblocks, fragmented = db.page_stats()
    if db.freelist_count:
        find("medium", "freelist-pages",
             f"{db.freelist_count} freelist pages, deleted "
             "content may still be recoverable in the file")
    if freeblocks:
        find("low", "freeblocks",
             f"{freeblocks} pages carry freeblocks "
             "(deleted cells), counted not carved")
    if secrets:
        find("high", "secret-shaped-values",
             f"{len(secrets)} sampled cell values look like "
             "secrets (redacted)")
    if db.encoding_id != 1:
        find("info", "text-encoding", db.encoding)
    if db.largest_root:
        find("info", "auto-vacuum",
             "auto_vacuum on (largest root page "
             f"{db.largest_root})")
    if triggers:
        find("low", "triggers-present",
             f"{len(triggers)} triggers, opening this db in "
             "sqlite would run them on writes")
    return {
        "name": name, "kind": "sqlite", "size": len(blob),
        "header": {
            "page_size": db.page_size,
            "pages": db.pages_in_file,
            "size_pages_header": db.size_pages,
            "encoding": db.encoding,
            "user_version": db.user_version,
            "application_id": db.application_id,
            "schema_cookie": db.schema_cookie,
            "schema_format": db.schema_format,
            "change_counter": db.change_counter,
            "freelist_pages": db.freelist_count,
            "auto_vacuum": bool(db.largest_root),
            "incremental_vacuum": bool(db.incremental_vacuum),
            "wal_mode": db.read_version == 2,
            "sqlite_version_number": db.sqlite_version,
        },
        "counts": {
            "tables": len(tables), "views": len(views),
            "indexes": len(indexes),
            "triggers": len(triggers),
            "rows_total": total_rows,
            "cells_sampled": MAX_CELLS_SAMPLED - budget[0],
        },
        "tables": tables[:limit],
        "views": views[:limit],
        "indexes": indexes[:limit],
        "triggers": triggers[:limit],
        "page_types": page_counts,
        "freeblock_pages": freeblocks,
        "fragmented_bytes": fragmented,
        "sampled_text": {
            "urls": url_count,
            "hosts": dict(sorted(hosts.items(),
                                 key=lambda kv: -kv[1])[:limit]),
            "emails": email_count,
            "secrets_redacted": sorted(set(secrets))[:limit],
        },
        "findings": findings,
        "warnings": db.warnings,
        "error": None,
        "note": "own btree/record parser, db never opened by "
                "sqlite; cell values sampled for hosts/secrets "
                "only, not dumped; free pages counted, not "
                "carved; without-rowid rows not counted; wal "
                "frames overlaid newest-wins, salt/checksum "
                "not validated",
    }
