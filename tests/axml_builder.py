"""Build minimal binary AXML documents for tests.

Real APK manifests are binary, so the parser needs binary fixtures.
Writing a tiny encoder is easier than committing a mystery .apk blob
nobody can review.
"""

from __future__ import annotations

import struct


def _chunk(chunk_type: int, header_size: int, payload: bytes) -> bytes:
    return struct.pack("<HHI", chunk_type, header_size, 8 + len(payload)) + payload


def _string_pool(strings: list[str]) -> bytes:
    offsets = []
    blob = b""
    for s in strings:
        offsets.append(len(blob))
        encoded = s.encode("utf-8")
        blob += bytes([len(s), len(encoded)]) + encoded + b"\x00"
    while len(blob) % 4:
        blob += b"\x00"
    header = struct.pack(
        "<IIIII", len(strings), 0, 0x100, 28 + 4 * len(strings), 0
    )
    offsets_blob = b"".join(struct.pack("<I", o) for o in offsets)
    return _chunk(0x0001, 28, header + offsets_blob + blob)


def build_axml(tree: tuple) -> bytes:
    """tree = (name, {attr: value}, [children...]); values str/int/bool."""
    strings: list[str] = []

    def intern(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    def collect(node):
        name, attrs, children = node
        intern(name)
        for key, value in attrs.items():
            intern(key)
            if isinstance(value, str):
                intern(value)
        for child in children:
            collect(child)

    collect(tree)

    def encode(node) -> bytes:
        name, attrs, children = node
        attr_blob = b""
        for key, value in attrs.items():
            if isinstance(value, bool):
                raw, dtype, data = 0xFFFFFFFF, 0x12, 1 if value else 0
            elif isinstance(value, int):
                raw, dtype, data = 0xFFFFFFFF, 0x10, value
            else:
                raw = dtype_data = intern(str(value))
                dtype, data = 0x03, dtype_data
            attr_blob += struct.pack(
                "<IIIHBBI", 0xFFFFFFFF, intern(key), raw, 8, 0, dtype, data
            )
        start = _chunk(
            0x0102,
            16,
            struct.pack(
                "<IIIIHHHHHH",
                0, 0xFFFFFFFF, 0xFFFFFFFF, intern(name),
                20, 20, len(attrs), 0xFFFF, 0xFFFF, 0xFFFF,
            )
            + attr_blob,
        )
        body = b"".join(encode(c) for c in children)
        end = _chunk(
            0x0103, 16,
            struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, intern(name)),
        )
        return start + body + end

    chunks = _string_pool(strings) + encode(tree)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks
