import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.sqlite import SqliteError, analyze_sqlite, \
    parse_sqlite


def make_db(path, wal=True):
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE accounts(id INTEGER PRIMARY KEY, "
        "user TEXT, password TEXT, session_token TEXT)")
    conn.execute(
        "CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("CREATE INDEX idx_notes ON notes(body)")
    conn.execute("CREATE VIEW v AS SELECT user FROM accounts")
    conn.execute(
        "INSERT INTO accounts VALUES(1,'nocoe','hunter2','tok')")
    conn.execute(
        "INSERT INTO notes VALUES(1,'see https://example.com/x "
        "mail a@b.com api_key= abcdefgh1234')")
    conn.execute("INSERT INTO notes VALUES(2,?)",
                 ("x" * 9000 + " https://overflow.example/y",))
    for i in range(3, 200):
        conn.execute("INSERT INTO notes VALUES(?,'filler')", (i,))
    conn.commit()
    return conn


class SqliteTest(unittest.TestCase):
    def test_wal_overlay_and_schema(self):
        with tempfile.TemporaryDirectory() as d:
            p = str(Path(d) / "app.db")
            conn = make_db(p)      # keep open: data lives in wal
            try:
                r = analyze_sqlite(p)
            finally:
                conn.close()
            self.assertEqual(r["kind"], "sqlite")
            self.assertEqual(r["header"]["encoding"], "utf-8")
            self.assertTrue(r["header"]["wal_mode"])
            self.assertEqual(r["counts"]["tables"], 2)
            self.assertEqual(r["counts"]["views"], 1)
            self.assertEqual(r["counts"]["indexes"], 1)
            tables = {t["name"]: t for t in r["tables"]}
            self.assertEqual(tables["notes"]["rows"], 199)
            self.assertEqual(tables["accounts"]["rows"], 1)
            self.assertEqual(
                tables["accounts"]["sensitive_columns"],
                ["password", "session_token"])
            self.assertGreater(r["wal"]["frames"], 0)
            json.dumps(r)

    def test_sampled_text_and_overflow(self):
        with tempfile.TemporaryDirectory() as d:
            p = str(Path(d) / "app.db")
            conn = make_db(p)
            try:
                r = analyze_sqlite(p)
            finally:
                conn.close()
            hosts = r["sampled_text"]["hosts"]
            self.assertEqual(hosts.get("example.com"), 1)
            # url sits past an overflow page boundary
            self.assertEqual(hosts.get("overflow.example"), 1)
            self.assertEqual(r["sampled_text"]["emails"], 1)
            secrets = r["sampled_text"]["secrets_redacted"]
            self.assertEqual(len(secrets), 1)
            self.assertNotIn("abcdefgh1234", json.dumps(secrets))
            kinds = {f["kind"] for f in r["findings"]}
            self.assertIn("sensitive-columns", kinds)
            self.assertIn("secret-shaped-values", kinds)
            self.assertIn("wal-not-checkpointed", kinds)

    def test_checkpointed_db_and_freelist(self):
        with tempfile.TemporaryDirectory() as d:
            p = str(Path(d) / "app.db")
            conn = sqlite3.connect(p)
            conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, "
                         "body TEXT)")
            for i in range(300):
                conn.execute("INSERT INTO t VALUES(?,?)",
                             (i, "y" * 500))
            conn.commit()
            conn.execute("DELETE FROM t WHERE id >= 10")
            conn.commit()
            conn.close()
            r = analyze_sqlite(p)
            self.assertEqual(r["tables"][0]["rows"], 10)
            self.assertGreater(r["header"]["freelist_pages"], 0)
            self.assertIn("freelist-pages",
                          {f["kind"] for f in r["findings"]})

    def test_garbage_rejected(self):
        with self.assertRaises(SqliteError):
            parse_sqlite(b"not a database" * 20, "x.db")
        with self.assertRaises(SqliteError):
            parse_sqlite(b"SQLite format 3\0" + b"\0" * 20, "x.db")

    def test_cli_and_mcp(self):
        from matryoshka.cli import main
        from matryoshka.mcp import TOOLS, handle
        with tempfile.TemporaryDirectory() as d:
            p = str(Path(d) / "app.db")
            conn = make_db(p, wal=False)
            conn.close()
            self.assertEqual(main(["sqlite", p]), 0)
            self.assertEqual(main([p]), 0)      # bare .db routes
            self.assertEqual(len(TOOLS), 35)
            resp = handle({"jsonrpc": "2.0", "id": 1,
                           "method": "tools/call",
                           "params": {"name": "analyze_sqlite",
                                      "arguments": {"path": p}}})
            self.assertIn("accounts",
                          resp["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
