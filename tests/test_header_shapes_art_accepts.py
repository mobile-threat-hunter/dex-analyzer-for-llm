"""Header shapes ART loads must load here too (dexllm#148).

The vendored slicer's `Reader::ValidateHeader` refused three header shapes that
ART's `DexFileVerifier` accepts:

* a non-empty LINK section (`link_size` / `link_off`). ART range-checks it with
  `CheckValidOffsetAndSize(..., alignment 0, "link")` (`dex_file_verifier.cc:689`)
  and never reads it (`dex_file.h:144-145`: `// unused`);
* an unaligned `data_size`, and
* an unaligned `data_off` — ART bounds the data section with alignment 0
  (`:723-727`, "Unaligned, spec doesn't talk about it"); and
* a map list placed BEFORE the data section (`map_off < data_off`). ART gives
  the map list its own case (`:2510`) and holds only the data SUBSECTIONS to the
  data range (`CheckIntraDataSection`, `:2423-2430`).

The last one needed the gate's half too: `VerifyDex` did not port that range
check, and the slicer's `map_off >= data_off` was standing in for it. Both now
match ART — the range check is in `VerifyDex::CheckMap`, the slicer check is
gone — and so does ART's "should be after header" lower bound (`:594-595`),
which a v41 slice needs (adversarial review of dexllm#148).

Such a dex passed `verify()` (`valid: True`, `art_open: True`) and then refused
to load at all: "passed structural verification but could not be parsed". A
non-empty link section is the realistic one — bytes appended after the map list,
covered by both checksums, inert at runtime, and fatal to every slicer-based
parser.

Every craft here is built from the committed `tests/data/multidex.apk`, with
`file_size`, the SHA-1 and the adler32 recomputed, so each runs in the
corpus-less CI leg and the dex is one ART would open (no checksum deviation).
"""

import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

import dexllm

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE = REPO_ROOT / "tests" / "data" / "multidex.apk"
READER = REPO_ROOT / "vendor/dexkit_core/Core/third_party/slicer/reader.cc"

_LINK = 0x2C  # link_size, link_off
_MAP_OFF = 0x34
_DATA = 0x68  # data_size, data_off


@pytest.fixture(scope="module")
def base() -> bytes:
    return zipfile.ZipFile(io.BytesIO(FIXTURE.read_bytes())).read("classes.dex")


def _seal(b: bytearray) -> bytes:
    """Make the header agree with the bytes: file_size, SHA-1, adler32."""
    struct.pack_into("<I", b, 0x20, len(b))
    b[12:32] = hashlib.sha1(bytes(b[32:])).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])))
    return bytes(b)


def _link_tail(dex: bytes, payload: bytes) -> bytes:
    """Append `payload` and declare it as the link section."""
    b = bytearray(dex) + payload
    struct.pack_into("<II", b, _LINK, len(payload), len(dex))
    return _seal(b)


def _link_inside(dex: bytes) -> bytes:
    """A link section over bytes something else already owns. ART only asks
    that the span be in the file, so this is legal too."""
    b = bytearray(dex)
    struct.pack_into("<II", b, _LINK, 4, 0x70)
    return _seal(b)


def _link_over_header(dex: bytes) -> bytes:
    """`link_off = 0`. ART's "should be after header" compares the offset with
    the header's START (`dex_file_verifier.cc:594-595`, `PtrToOffset(header_)`),
    which is 0 for a standalone dex, so a link section over the header is legal."""
    b = bytearray(dex)
    struct.pack_into("<II", b, _LINK, 4, 0)
    return _seal(b)


def _data_size_unaligned(dex: bytes) -> bytes:
    """One pad byte, counted into data_size: in-file, no section moves."""
    b = bytearray(dex) + b"\0"
    ds, do = struct.unpack_from("<II", b, _DATA)
    struct.pack_into("<I", b, _DATA, ds + 1)
    return _seal(b)


def _data_off_unaligned(dex: bytes) -> bytes:
    """data_off moved down by one byte, data_size up by one: the same end."""
    b = bytearray(dex)
    ds, do = struct.unpack_from("<II", b, _DATA)
    struct.pack_into("<II", b, _DATA, ds + 1, do - 1)
    return _seal(b)


def _map_before_data(dex: bytes) -> bytes:
    """Move the map list to just after class_defs and start the data section
    past it, shifting every data offset by the map's size. ART loads this (the
    SDK `dexdump` opens it); the slicer refused it via `map_off >= data_off`.

    Walks the fixture's own structure — strings, protos, class_defs, two code
    items (no tries), one class_data — and asserts each premise, so a changed
    fixture fails here instead of producing a malformed craft.
    """
    b = bytearray(dex)
    (map_off,) = struct.unpack_from("<I", b, _MAP_OFF)
    sid_n, sid_off, _, _, pid_n, pid_off = struct.unpack_from("<6I", b, 0x38)
    cd_n, cd_off, _, data_off = struct.unpack_from("<4I", b, 0x60)
    assert cd_n == 1 and map_off > data_off
    new_map = cd_off + 32 * cd_n
    assert new_map == data_off, "premise: data begins right after class_defs"
    (n,) = struct.unpack_from("<I", b, map_off)
    items = [struct.unpack_from("<HHII", b, map_off + 4 + 12 * i) for i in range(n)]
    delta = 4 + 12 * n
    assert delta % 4 == 0 and map_off + delta == len(b), "premise: map is last"

    def sh(o):
        return o + delta if o >= data_off else o

    def fix_u4(o):
        v = struct.unpack_from("<I", b, o)[0]
        if v:
            struct.pack_into("<I", b, o, sh(v))

    for i in range(sid_n):
        fix_u4(sid_off + 4 * i)
    for i in range(pid_n):
        fix_u4(pid_off + 12 * i + 8)
    for f in (12, 20, 24, 28):  # interfaces, annotations, class_data, static_values
        fix_u4(cd_off + f)
    code = [off for t, _, cnt, off in items if t == 0x2001]
    (o,) = code
    for _ in range([cnt for t, _, cnt, _ in items if t == 0x2001][0]):
        _, _, _, tries, _, isz = struct.unpack_from("<HHHHII", b, o)
        assert tries == 0
        fix_u4(o + 8)  # debug_info_off
        o = (o + 16 + 2 * isz + 3) & ~3

    def uleb(p):
        v = s_ = 0
        while True:
            c = b[p]
            p += 1
            v |= (c & 0x7F) << s_
            s_ += 7
            if c < 0x80:
                return v, p

    (p,) = [off for t, _, _, off in items if t == 0x2000]
    counts = []
    for _ in range(4):
        v, p = uleb(p)
        counts.append(v)
    for _ in range(counts[0] + counts[1]):
        p = uleb(uleb(p)[1])[1]
    for _ in range(counts[2] + counts[3]):
        p = uleb(uleb(p)[1])[1]
        start = p
        v, p = uleb(p)
        if v:  # code_off, re-encoded at the same width
            enc = bytearray()
            x = v + delta
            while True:
                c, x = x & 0x7F, x >> 7
                enc.append(c | 0x80 if x else c)
                if not x:
                    break
            assert len(enc) == p - start
            b[start:p] = enc
    moved = sorted(
        ((t, u, c, new_map if t == 0x1000 else sh(off)) for t, u, c, off in items),
        key=lambda it: it[3],
    )
    mp = struct.pack("<I", n) + b"".join(struct.pack("<HHII", *it) for it in moved)
    out = b[:new_map] + mp + b[new_map:map_off]
    struct.pack_into("<I", out, _MAP_OFF, new_map)
    struct.pack_into("<II", out, _DATA, len(out) - (new_map + delta), new_map + delta)
    return _seal(out)


CRAFTS = {
    "link_tail": lambda d: _link_tail(d, b"\x36\x43\xe4\x1c"),
    "link_tail_odd_length": lambda d: _link_tail(d, bytes(range(41))),
    "link_inside": _link_inside,
    "link_over_header": _link_over_header,
    "data_size_unaligned": _data_size_unaligned,
    "data_off_unaligned": _data_off_unaligned,
    "map_before_data": _map_before_data,
}


@pytest.fixture(scope="module")
def reference(base, tmp_path_factory):
    p = tmp_path_factory.mktemp("ref") / "base.dex"
    p.write_bytes(base)
    dk = dexllm.DexKit(str(p))
    classes = sorted(dk.list_classes())
    assert classes, "premise broken: the fixture dex declares no class"
    return classes, {c: dk.decompile_class(c) for c in classes}


@pytest.mark.parametrize("name", sorted(CRAFTS))
def test_the_craft_moves_exactly_the_header_field_it_names(base, name):
    """Premise: each craft changes the field it is about and nothing that would
    let it pass for another reason. The link crafts keep data_* as they were;
    the data crafts keep link_* zero."""
    b = CRAFTS[name](base)
    ls, lo = struct.unpack_from("<II", b, _LINK)
    ds, do = struct.unpack_from("<II", b, _DATA)
    bds, bdo = struct.unpack_from("<II", base, _DATA)
    if name == "map_before_data":
        (mo,) = struct.unpack_from("<I", b, _MAP_OFF)
        assert mo < do and (ls, lo) == (0, 0) and do % 4 == 0
    elif name.startswith("link"):
        assert ls != 0 and (lo != 0 or name == "link_over_header")
        assert (ds, do) == (bds, bdo)
    else:
        assert (ls, lo) == (0, 0)
        assert ds % 4 != 0 if name == "data_size_unaligned" else do % 4 != 0


@pytest.mark.parametrize("lenient", [False, True])
@pytest.mark.parametrize("name", sorted(CRAFTS))
def test_an_art_legal_header_shape_verifies_and_loads(
    base, reference, tmp_path, name, lenient
):
    p = tmp_path / f"{name}.dex"
    p.write_bytes(CRAFTS[name](base))

    rows = dexllm.verify(str(p), lenient=lenient)
    assert [(r["valid"], r["art_deviations"], r["art_open"]) for r in rows] == [
        (True, [], True)
    ], rows

    dk = dexllm.DexKit(str(p), lenient=lenient)
    classes, texts = reference
    assert sorted(dk.list_classes()) == classes
    for c in classes:
        assert dk.decompile_class(c) == texts[c]
    assert dk.load_status()["complete"]


def test_a_link_section_past_the_end_of_file_is_still_rejected(base, tmp_path):
    """The relaxation is the slicer's, not the gate's: VerifyDex still makes
    ART's range check, so a link section outside the file is refused."""
    b = bytearray(base)
    struct.pack_into("<II", b, _LINK, 8, len(b) - 4)
    p = tmp_path / "link_oob.dex"
    p.write_bytes(_seal(b))
    rows = dexllm.verify(str(p))
    assert not rows[0]["valid"] and "link" in rows[0]["reason"], rows
    with pytest.raises(RuntimeError):
        dexllm.DexKit(str(p))


def _validate_header_body() -> str:
    from test_arg_opcode_coverage import _strip_comments

    src = _strip_comments(READER.read_text())
    start = src.index("void Reader::ValidateHeader()")
    return src[start : src.index("\n}\n", start)]


def test_the_slicer_makes_none_of_the_header_checks_art_does_not():
    """Source pin. Each removed check refused a dex ART loads, and the one kept
    longest — `map_off >= data_off` — was standing in for an ART range check the
    gate did not port. The gate makes that check now (see the two cases below),
    so nothing here needs the slicer to."""
    body = " ".join(_validate_header_body().split())
    for gone in (
        "link_size",
        "link_off",
        "data_size % 4",
        "data_off % 4",
        "map_off, header_->data_off",
    ):
        assert gone not in body, f"ValidateHeader checks {gone!r} again"


def test_a_data_subsection_before_data_off_is_rejected_by_the_gate(base, tmp_path):
    """ART `CheckIntraDataSection` :2427 — the half of `map_off >= data_off` that
    IS ART's rule: data_off moved past the map leaves string_data / code / ...
    before the data range. Rejected at the GATE now, with ART's own message, so
    `verify()` and the load agree (it used to verify valid and fail to load)."""
    b = bytearray(base)
    (map_off,) = struct.unpack_from("<I", b, _MAP_OFF)
    struct.pack_into("<II", b, _DATA, len(b) - (map_off + 4), map_off + 4)
    p = tmp_path / "data_after_map.dex"
    p.write_bytes(_seal(b))
    for lenient in (False, True):
        rows = dexllm.verify(str(p), lenient=lenient)
        assert [(r["valid"], r["reason"]) for r in rows] == [
            (False, "Bad offset for data subsection")
        ], rows


CONTAINER = REPO_ROOT / "tests" / "data" / "multidex-container.dex"


def test_a_v41_slice_section_before_its_own_header_is_rejected(tmp_path):
    """ART :594-595 compares a section offset with where THIS dex's header sits
    in the data range — 0 standalone, the slice's offset in a v41 container. A
    link section at offset 4 of the second slice (header at 564) is refused by
    ART ("should be after header(564)") and loaded by the build that dropped the
    slicer's link check without porting this bound (adversarial review)."""
    raw = bytearray(CONTAINER.read_bytes())
    assert [r["valid"] for r in dexllm.verify(str(CONTAINER))] == [True, True]
    h = 564
    assert raw[h : h + 4] == b"dex\n"
    struct.pack_into("<II", raw, h + _LINK, 4, 4)
    (fs,) = struct.unpack_from("<I", raw, h + 0x20)
    raw[h + 12 : h + 32] = hashlib.sha1(bytes(raw[h + 32 : h + fs])).digest()
    struct.pack_into("<I", raw, h + 8, zlib.adler32(bytes(raw[h + 12 : h + fs])))
    p = tmp_path / "v41_link_below_header.dex"
    p.write_bytes(bytes(raw))
    rows = dexllm.verify(str(p))
    assert rows[1]["valid"] is False
    assert rows[1]["reason"] == "Offset before header for link"


def test_a_v41_slice_link_section_inside_its_own_dex_loads(tmp_path):
    """The other side of the same bound: at or after the slice's header is
    legal, so the container still loads whole."""
    raw = bytearray(CONTAINER.read_bytes())
    h = 564
    struct.pack_into("<II", raw, h + _LINK, 4, h)
    (fs,) = struct.unpack_from("<I", raw, h + 0x20)
    raw[h + 12 : h + 32] = hashlib.sha1(bytes(raw[h + 32 : h + fs])).digest()
    struct.pack_into("<I", raw, h + 8, zlib.adler32(bytes(raw[h + 12 : h + fs])))
    p = tmp_path / "v41_link_at_header.dex"
    p.write_bytes(bytes(raw))
    assert [r["valid"] for r in dexllm.verify(str(p))] == [True, True]
    assert sorted(dexllm.DexKit(str(p)).list_classes()) == ["LMain;", "LSecond;"]


def test_a_v41_slice_data_range_is_the_container_not_data_off(tmp_path):
    """ART builds a v41 dex's data range from the slice's header to the end of
    the container and ignores data_off there (`dex_file_verifier.cc:731-733`);
    data_off only has to be in range (`:723`). So a slice whose data_off/size
    name a small window AFTER its own data items is legal. Holding the
    subsections to [data_off, data_off + data_size] for a container dex would
    refuse it — the mutant this case exists for (G3 in the dexllm#148 matrix
    survived every other case, since the fixture's slices carry data_off = 0)."""
    raw = bytearray(CONTAINER.read_bytes())
    h = 564
    struct.pack_into("<II", raw, h + _DATA, 0x10, 0x400)  # data_size, data_off
    (fs,) = struct.unpack_from("<I", raw, h + 0x20)
    raw[h + 12 : h + 32] = hashlib.sha1(bytes(raw[h + 32 : h + fs])).digest()
    struct.pack_into("<I", raw, h + 8, zlib.adler32(bytes(raw[h + 12 : h + fs])))
    p = tmp_path / "v41_data_window.dex"
    p.write_bytes(bytes(raw))
    assert [r["valid"] for r in dexllm.verify(str(p))] == [True, True]
    assert sorted(dexllm.DexKit(str(p)).list_classes()) == ["LMain;", "LSecond;"]


def _n_type_dex(ntypes: int) -> bytes:
    """A class-less dex declaring `ntypes` sorted types `LA000000;`, ...: header,
    string_ids, type_ids, string_data, map. Nothing else is needed to reach the
    header's size limit."""

    def uleb(n: int) -> bytes:
        out = bytearray()
        while True:
            c, n = n & 0x7F, n >> 7
            out.append(c | 0x80 if n else c)
            if not n:
                return bytes(out)

    names = [b"LA%06d;" % i for i in range(ntypes)]
    sid_off = 0x70
    tid_off = sid_off + 4 * ntypes
    data_off = tid_off + 4 * ntypes
    sdata = bytearray()
    offs = []
    for n in names:
        offs.append(data_off + len(sdata))
        sdata += uleb(len(n)) + n + b"\0"
    map_off = (data_off + len(sdata) + 3) & ~3
    items = [
        (0x0000, 1, 0),
        (0x0001, ntypes, sid_off),
        (0x0002, ntypes, tid_off),
        (0x2002, ntypes, data_off),
        (0x1000, 1, map_off),
    ]
    mp = struct.pack("<I", len(items)) + b"".join(
        struct.pack("<HHII", t, 0, c, o) for t, c, o in items
    )
    body = (
        struct.pack(f"<{ntypes}I", *offs)
        + struct.pack(f"<{ntypes}I", *range(ntypes))
        + bytes(sdata)
        + bytes(map_off - data_off - len(sdata))
        + mp
    )
    hdr = bytearray(0x70)
    hdr[0:8] = b"dex\n035\0"
    struct.pack_into("<II", hdr, 0x24, 0x70, 0x12345678)
    struct.pack_into("<5I", hdr, 0x34, map_off, ntypes, sid_off, ntypes, tid_off)
    struct.pack_into("<II", hdr, _DATA, 0x70 + len(body) - data_off, data_off)
    return _seal(hdr + body)


@pytest.mark.parametrize("ntypes, valid", [(0xFFFF, True), (0x10000, False)])
def test_the_type_id_limit_is_arts(tmp_path, ntypes, valid):
    """ART caps type_ids (and proto_ids) at kDexNoIndex16 = 0xFFFF (`:705`,
    `:710`): an index into either is a u2 in the instruction stream. The gate
    capped them at 0xFFFFFFFE, so a 65536-type dex verified valid and the
    slicer's own `type_ids_size < 65536` then refused it — unloadable, ART-
    refused, and called valid (the dexllm#148 shape, found by its delta review).
    The boundary is pinned in both directions."""
    p = tmp_path / f"types_{ntypes}.dex"
    p.write_bytes(_n_type_dex(ntypes))
    row = dexllm.verify(str(p))[0]
    if valid:
        assert row["valid"], row
        dk = dexllm.DexKit(str(p))
        assert dk.load_status()["complete"]
    else:
        assert (row["valid"], row["reason"]) == (False, "Too many type-ids"), row


def test_the_proto_id_limit_is_arts():
    """The proto half of the same limit, pinned at source: a 65536-proto dex
    needs 65536 distinct sorted protos, which is more craft than the rule is
    worth when the line it would test is the type one's twin."""
    from test_arg_opcode_coverage import _strip_comments

    src = " ".join(
        _strip_comments(
            (REPO_ROOT / "native/core_ext/dex_verifier.cpp").read_text()
        ).split()
    )
    assert 'CheckSizeLimit(header_->type_ids_size, 0xFFFF, "type-ids")' in src
    assert 'CheckSizeLimit(header_->proto_ids_size, 0xFFFF, "proto-ids")' in src
