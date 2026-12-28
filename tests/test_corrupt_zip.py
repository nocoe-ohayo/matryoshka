import io
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from matryoshka.analysis import analyze
from matryoshka.dex import DexError


def corrupt_deflate_zip(name, payload):
    """zip whose one deflated entry no longer inflates.

    mutation fuzzing the demo apk kept hitting this: the dex
    entry read raised zlib.error, which nobody caught, so a
    rotten apk got a traceback instead of a warning.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, payload)
    raw = bytearray(buf.getvalue())
    # local header: 30 bytes + filename, then the deflate stream
    start = 30 + len(name)
    for i in range(start, min(start + 24, len(raw))):
        raw[i] ^= 0xFF
    # make sure this fixture really is broken the way we think
    try:
        with zipfile.ZipFile(io.BytesIO(bytes(raw))) as zf:
            zf.read(name)
    except zlib.error:
        return bytes(raw)
    raise AssertionError("fixture did not break deflate")


class CorruptZipTest(unittest.TestCase):
    def test_rotten_dex_entry_is_a_warning_not_a_traceback(self):
        blob = corrupt_deflate_zip("classes.dex", b"dex\n035\x00" + bytes(4000))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rotten.apk"
            p.write_bytes(blob)
            with self.assertRaises(DexError) as cm:
                analyze(str(p))
            self.assertIn("classes.dex", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
