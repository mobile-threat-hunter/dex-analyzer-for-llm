"""Control flow a single pass cannot nest is still written as the code runs it.

dexllm#114, #116, #142, #143, #144, #145 and #146 were all one defect: DAD walks
the graph once and writes a block where it first meets it, so a block two parts
of the method need went to one of them and the other lost it. Every region plan
is now checked against the flow graph, and one that disagrees is laid out again
with labeled blocks.

``tests/data/regions.smali`` is written in a vocabulary small enough to run:
``R.m(k)`` and ``R.f = k`` record ``k``, ``R.t()`` / ``R.n()`` take a decision, and any call
can be made to throw (not the store). So the test does not pin a layout for its own sake -- it
runs the bytecode and the rendered Java on the same inputs and compares what
they do.
"""

from __future__ import annotations

import hashlib
import itertools
import pathlib
import re
import struct
import zlib

import pytest

import dexllm

DATA = pathlib.Path(__file__).parent / "data"
DEX = DATA / "regions.dex"
SOURCE = DATA / "regions.smali"

# No Java statement has a loop with two entries.
IRREDUCIBLE = {"twoEntries", "caughtNowhere"}

SUPERS = {
    "IOException": {"IOException", "Exception", "Throwable"},
    "RuntimeException": {"RuntimeException", "Exception", "Throwable"},
    "Error": {"Error", "Throwable"},
}
EVENTS = 40  # a run is compared up to here: some inputs loop for ever


class _Done(Exception):
    """The run is over, or as long as it needs to be."""


class _Thrown(Exception):
    def __init__(self, kind: str) -> None:
        self.kind = kind


class _Jump(Exception):
    def __init__(self, word: str, label: str | None) -> None:
        self.word, self.label = word, label


class _World:
    """The calls' side of a run: the decisions, and the calls that throw."""

    def __init__(self, decisions: tuple[int, ...], throws: dict[int, str]) -> None:
        self.decisions = list(decisions)
        self.throws = throws
        self.trace: list[object] = []

    def call(self, name: str, arg: int | None = None) -> int:
        if len(self.trace) >= EVENTS:
            raise _Done
        self.trace.append((name, arg))
        if len(self.trace) - 1 in self.throws and name != "f":
            raise _Thrown(self.throws[len(self.trace) - 1])
        if name in ("m", "f"):
            return 0
        return self.decisions.pop(0) if self.decisions else 0


# ---- the bytecode ----------------------------------------------------------


def _methods() -> dict[str, tuple[list[list[str]], dict[str, int], list, dict]]:
    out = {}
    for m in re.finditer(
        r"^\.method [^\n]* (\S+)\(\)V\n(.*?)^\.end method",
        SOURCE.read_text(),
        re.S | re.M,
    ):
        code: list[list[str]] = []
        labels: dict[str, int] = {}
        catches, tables = [], {}
        table: list[str] | None = None
        last = ""
        for line in m[2].split("\n"):
            s = line.strip()
            if not s or s.startswith((".registers", "#")):
                continue
            if s.startswith(".packed-switch"):
                assert s.endswith("0x0")
                table = tables[last] = []
            elif s == ".end packed-switch":
                table = None
            elif table is not None:
                table.append(s)
            elif s.startswith(".catch"):
                c = re.match(r"\.catch(all| \S+;) \{(:\w+) \.\. (:\w+)\} (:\w+)", s)
                assert c, s
                kind = "Throwable" if c[1] == "all" else c[1].split("/")[-1][:-1]
                catches.append((c[2], c[3], kind, c[4]))
            elif s.startswith(":"):
                labels[s] = len(code)
                last = s
            else:
                code.append(s.replace(",", "").split())
        out[m[1]] = (code, labels, catches, tables)
    return out


def _run_bytecode(method, world: _World) -> None:
    code, labels, catches, tables = method
    regs: dict[str, object] = {}
    pc, result, caught = 0, 0, ""
    while True:
        op, *args = code[pc]
        try:
            if op == "const/4":
                regs[args[0]] = int(args[1], 16)
            elif op == "invoke-static":
                name = re.fullmatch(r"LR;->(\w)\(I?\)[VZI]", args[1])
                assert name, args
                reg = args[0].strip("{}")
                result = world.call(name[1], regs[reg] if reg else None)  # type: ignore[arg-type]
            elif op == "sput":
                assert args[1] == "LR;->f:I", args
                world.call("f", regs[args[0]])  # type: ignore[arg-type]
            elif op == "move-result":
                regs[args[0]] = result
            elif op == "move-exception":
                regs[args[0]] = caught
            elif op == "throw":
                raise _Thrown(str(regs[args[0]]))
            elif op == "return-void":
                return
            elif op in ("if-eqz", "if-nez"):
                if (regs[args[0]] == 0) == (op == "if-eqz"):
                    pc = labels[args[1]]
                    continue
            elif op == "goto":
                pc = labels[args[0]]
                continue
            elif op == "packed-switch":
                table, at = tables[args[1]], regs[args[0]]
                if at < len(table):  # type: ignore[operator]
                    pc = labels[table[at]]  # type: ignore[index]
                    continue
            else:
                raise AssertionError(op)
        except _Thrown as thrown:
            for start, end, kind, handler in catches:
                if labels[start] <= pc < labels[end] and kind in SUPERS[thrown.kind]:
                    pc, caught = labels[handler], thrown.kind
                    break
            else:
                raise
            continue
        pc += 1


# ---- the Java --------------------------------------------------------------


def _condition(s: str):
    """``R.t()`` under ``!``, ``&&``, ``||`` and parentheses."""
    tokens = re.findall(r"R\.t\(\)|&&|\|\||[!()]", s)
    assert "".join(tokens) == s.replace(" ", ""), s

    def unary():
        token = tokens.pop(0)
        if token == "!":
            inner = unary()
            return lambda w: not inner(w)
        if token == "(":
            inner = binary()
            assert tokens.pop(0) == ")"
            return inner
        assert token == "R.t()", s
        return lambda w: w.call("t") != 0

    def binary():
        left = unary()
        while tokens and tokens[0] in ("&&", "||"):
            op, a, b = tokens.pop(0), left, unary()
            left = (
                (lambda w, a=a, b=b: a(w) and b(w))
                if op == "&&"
                else (lambda w, a=a, b=b: a(w) or b(w))
            )
        return left

    out = binary()
    assert not tokens, s
    return out


def _parse(lines: list[str], i: int) -> tuple[list[tuple], int, str]:
    """The statements from line ``i`` to the ``}`` that ends them, and that line."""
    out: list[tuple] = []
    while True:
        s = lines[i].strip()
        if s.startswith("}"):
            return out, i, s
        label = None
        if m := re.match(r"(\w+): (?=\{|while|do|switch)(.*)", s):
            label, s = m[1], m[2]
        if m := re.fullmatch(r"R\.m\((\w+)\);", s):
            out.append(("mark", "m", int(m[1]) if m[1].isdigit() else m[1]))
        elif m := re.fullmatch(r"R\.f = (\d+);", s):
            out.append(("mark", "f", int(m[1])))
        elif s == "return;":
            out.append(("return",))
        elif m := re.fullmatch(r"throw (\w+);", s):
            out.append(("throw", m[1]))
        elif m := re.fullmatch(r"(?:int )?(\w+) = (\d+);", s):
            out.append(("set", m[1], int(m[2])))
        elif m := re.fullmatch(r"(?:int |boolean )?(?:(\w+) = )?R\.([nt])\(\);", s):
            out.append(("take", m[1], m[2]))
        elif m := re.fullmatch(r"(?:Exception |Throwable )?(\w+) = (\w+);", s):
            out.append(("copy", m[1], m[2]))
        elif re.fullmatch(r"([\w.]*(Exception|Throwable)|int) \w+;", s):
            pass  # a declaration
        elif m := re.fullmatch(r"(break|continue)(?: (\w+))?;", s):
            out.append(("jump", m[1], m[2]))
        elif m := re.fullmatch(r"case (\d+):", s):
            out.append(("label", int(m[1])))
        elif s == "default:":
            out.append(("label", None))
        elif s == "{":
            body, i, end = _parse(lines, i + 1)
            assert end == "}", end
            out.append(("block", label, body))
        elif m := re.fullmatch(r"if \((.*)\) \{", s):
            then, i, end = _parse(lines, i + 1)
            other: list[tuple] = []
            if end == "} else {":
                other, i, end = _parse(lines, i + 1)
            assert end == "}", end
            out.append(("if", _condition(m[1]), then, other))
        elif m := re.fullmatch(r"while ?\((.*)\) \{", s):
            body, i, end = _parse(lines, i + 1)
            assert end == "}", end
            test = None if m[1] == "true" else _condition(m[1])
            out.append(("while", label, test, body))
        elif s == "do {":
            body, i, end = _parse(lines, i + 1)
            m = re.fullmatch(r"\} while ?\((.*)\);", end)
            assert m, end
            out.append(("do", label, _condition(m[1]), body))
        elif s == "switch (R.n()) {":
            body, i, end = _parse(lines, i + 1)
            assert end == "}", end
            out.append(("switch", label, body))
        elif s == "try {":
            body, i, end = _parse(lines, i + 1)
            clauses = []
            while end != "}":
                m = re.fullmatch(r"\} catch \((.+) (\w+)\) \{", end)
                assert m, end
                clause, i, end = _parse(lines, i + 1)
                kinds = {k.split(".")[-1] for k in m[1].split(" | ")}
                clauses.append((kinds, m[2], clause))
            out.append(("try", body, clauses))
        else:
            raise AssertionError(f"not in the fixture's vocabulary: {s}")
        i += 1


def _body(text: str) -> list[tuple]:
    lines = text.strip().split("\n")
    return _parse(lines, lines.index("{") + 1)[0]


def _run_java(body: list[tuple], world: _World) -> None:
    names: dict[str, object] = {}

    def loop(label, pre, body, post) -> None:
        idle = 0
        while pre is None or pre(world):
            before = len(world.trace)
            try:
                block(body)
            except _Jump as j:
                if j.label not in (None, label):
                    raise
                if j.word == "break":
                    return
            if post is not None and not post(world):
                return
            idle = idle + 1 if len(world.trace) == before else 0
            assert idle < 3, "a loop that does nothing"

    def block(body: list[tuple]) -> None:
        for s in body:
            if s[0] == "mark":
                world.call(s[1], names[s[2]] if isinstance(s[2], str) else s[2])  # type: ignore[arg-type]
            elif s[0] == "set":
                names[s[1]] = s[2]
            elif s[0] == "take":
                names[s[1]] = world.call(s[2])
            elif s[0] == "return":
                raise _Done
            elif s[0] == "throw":
                raise _Thrown(str(names[s[1]]))
            elif s[0] == "copy":
                names[s[1]] = names[s[2]]
            elif s[0] == "jump":
                raise _Jump(s[1], s[2])
            elif s[0] == "block":
                try:
                    block(s[2])
                except _Jump as j:
                    if j.label is None or j.label != s[1]:
                        raise
            elif s[0] == "if":
                block(s[2] if s[1](world) else s[3])
            elif s[0] == "while":
                loop(s[1], s[2], s[3], None)
            elif s[0] == "do":
                loop(s[1], None, s[3], s[2])
            elif s[0] == "switch":
                value = world.call("n")
                labels = [x[1] for x in s[2] if x[0] == "label"]
                want = value if value in labels else None
                if want is None and None not in labels:
                    continue
                at = s[2].index(("label", want))
                try:
                    block(s[2][at:])
                except _Jump as j:
                    if j.word == "continue" or j.label not in (None, s[1]):
                        raise
            elif s[0] == "try":
                try:
                    block(s[1])
                except _Thrown as thrown:
                    for kinds, name, clause in s[2]:
                        if kinds & SUPERS[thrown.kind]:
                            names[name] = thrown.kind
                            block(clause)
                            break
                    else:
                        raise

    block(body)


# A statement javac calls unreachable is an error, whatever a run would do.
def _completes(body: list[tuple]) -> bool:
    """Whether ``body`` can complete normally (JLS 14.22); fails on dead code."""
    done = True
    for s in body:
        if s[0] == "label":
            done = True
            continue
        assert done, f"unreachable: {s}"
        if s[0] in ("return", "throw", "jump"):
            done = False
        elif s[0] == "if":
            # Not `and`: both arms are to be looked at.
            done = any([_completes(s[2]), _completes(s[3])])
        elif s[0] == "block":
            done = any([_completes(s[2]), _leaves(s[2], s[1], False)])
        elif s[0] == "while":
            _completes(s[3])
            done = s[2] is not None or _leaves(s[3], s[1], True)
        elif s[0] == "do":
            _completes(s[3])
            done = True  # its test is never constant here
        elif s[0] == "switch":
            done = any(
                [
                    _completes(s[2]),
                    ("label", None) not in s[2],
                    _leaves(s[2], s[1], True),
                ]
            )
        elif s[0] == "try":
            caught: set[str] = set()
            for kinds, _, _ in s[2]:
                assert not kinds & caught and "Throwable" not in caught, "dead clause"
                caught |= kinds
            done = any([_completes(s[1]), *[_completes(c[2]) for c in s[2]]])
    return done


def _leaves(body: list[tuple], label: str | None, bare: bool) -> bool:
    """Whether a ``break`` in ``body`` leaves the statement called ``label``."""
    for s in body:
        if s[0] == "jump" and s[1] == "break":
            if (bare and s[2] is None) or (s[2] is not None and s[2] == label):
                return True
            continue
        own = bare and s[0] not in ("while", "do", "switch")
        kids = [k for k in s[1:] if isinstance(k, list) and s[0] != "try"]
        if s[0] == "try":
            kids = [s[1], *[c[2] for c in s[2]]]
        if any(_leaves(k, label, own) for k in kids):
            return True
    return False


def _observe(run, *args) -> list[object]:
    world = _World(*args)
    try:
        run(world)
        world.trace.append("ends")
    except _Done:
        if len(world.trace) < EVENTS:
            world.trace.append("ends")
    except _Thrown as thrown:
        world.trace.append(("throws", thrown.kind))
    return world.trace


ONCE = [{at: kind} for at in range(6) for kind in sorted(SUPERS)]
INPUTS = [
    (decisions, throws)
    for decisions in itertools.product((0, 1, 2), repeat=4)
    for throws in [{}, *ONCE]
] + [
    (decisions, first | second)
    for decisions in itertools.product((0, 1), repeat=2)
    for first, second in itertools.product(ONCE, ONCE)
    if max(first) < min(second)
]


@pytest.fixture(scope="module")
def texts() -> dict[str, str]:
    dk = dexllm.DexKit(str(DEX))
    return {
        m.split("->")[1].split("(")[0]: dk.decompile_method(m)
        for m in dk.list_methods()
    }


METHODS = _methods()


def test_the_fixture_is_the_source(texts) -> None:
    """Every method of the source is in the dex, and has a body."""
    with_code = {n for n, t in texts.items() if "{" in t}
    assert set(METHODS) == with_code
    assert len(METHODS) == 51


@pytest.mark.parametrize(
    "name", sorted(set(METHODS) - {"<clinit>"} - IRREDUCIBLE) + ["<clinit>"]
)
def test_the_java_does_what_the_bytecode_does(name: str, texts) -> None:
    body = _body(texts[name])
    _completes(body)
    ends = set()
    for given in INPUTS:
        want = _observe(lambda w: _run_bytecode(METHODS[name], w), *given)
        assert _observe(lambda w: _run_java(body, w), *given) == want, given
        ends.add(str(want))
    assert len(ends) > 2  # the inputs tell paths apart


def test_a_body_no_layout_matches_is_marked(texts) -> None:
    """In the text and the AST alike, and no other body is."""
    marker = "control flow differs from the bytecode"
    dk = dexllm.DexKit(str(DEX))
    for name, text in texts.items():
        marked = [x for x in text.split("\n") if marker in x]
        if name not in METHODS:
            continue
        r = dk.decompile_method_ast(f"LRegions;->{name}()V")
        if name in IRREDUCIBLE:
            assert marked == [f"public static void {name}()  // {marker}"]
            assert r["ast"]["comments"] == [marker]
        else:
            assert not marked and r["ast"]["comments"] == [], name


def _layout(name: str) -> str:
    """Return the text of one method of ``layouts.dex``."""
    dk = dexllm.DexKit(str(DATA / "layouts.dex"))
    (m,) = (m for m in dk.list_methods() if m.startswith(f"LLayouts;->{name}("))
    return dk.decompile_method(m)


def test_a_layout_that_fits_is_kept() -> None:
    """DAD's, wherever the flow and the scopes agree with it."""
    assert "if ((p1 != 0) && (p1 != 3)) {" in _layout("folded")
    assert re.search(r"if \(p2 != null\) \{\s*try \{", _layout("closeQuietly"))
    assert re.search(r"try \{\s*return this\.size;\s*\}", _layout("size"))
    assert re.search(
        r'\{\s*try \{\s*p3\.put\("7", \(\(java\.util\.List\) null\)\);',
        _layout("intoTry"),
    )
    assert re.search(r'\{\s*try \{\s*p2\.append\("7"\);', _layout("stringIntoTry"))


def test_a_clause_keeps_a_value_nothing_reads() -> None:
    """The quotient's register is reused, but dividing can still throw."""
    text = _layout("quotientUnread")
    body, clause = text.split("} catch (ArithmeticException")
    assert "(p2 / p3);" in body.split("try {")[1]
    assert "return 1;" in body and "return 0;" in clause


def test_a_throw_its_own_clause_catches_never_ends() -> None:
    """Not a rethrow a ``finally`` compiles to, which is dropped."""
    text = _layout("throwsToItself")
    assert re.search(r"while\(true\) \{\s*try \{\s*throw v0;\s*\} catch", text)


def test_a_clause_that_goes_on_in_another_is_in_it() -> None:
    """Not of a ``try`` around it, which no code after the clause could be in."""
    text = _layout("clauseGoesOn")
    assert re.search(
        r"\} catch \(RuntimeException v0\) \{\s*try \{\s*Layouts\.use\(\);\s*"
        r"\} catch \(RuntimeException v0_e\) \{\s*p2 = 5;\s*\}\s*"
        r"if \(p2 != 0\) \{\s*p2 = 1;\s*\}\s*\}\s*Layouts\.use\(p2\);",
        text,
    )


def test_a_caught_exception_is_not_a_statement() -> None:
    """Code goes from this handler to the loop, and none to the handler."""
    text = _layout("loopRaisesNothing")
    assert "Throwable" not in text and "continue" not in text
    # Neither where the plan has to stay DAD's: it is declared there.
    dk = dexllm.DexKit(str(DATA / "regions.dex"))
    (m,) = (m for m in dk.list_methods() if m.startswith("LRegions;->caughtNowhere("))
    assert re.search(r"\n +[\w.]+ v1;\n", dk.decompile_method(m))
    assert "Unexpected op" not in str(dk.decompile_method_ast(m)["ast"])


def test_a_handler_in_an_instructions_tail_is_read_from_the_next_one(tmp_path) -> None:
    """Its block is written once per caught type, each with its payloads."""
    dex = bytearray((DATA / "layouts.dex").read_bytes())
    # const/high16 v0, 0x7f110000; move-exception v1
    move = dex.index(b"\x15\x00\x11\x7f\x0d\x01") + 4
    (item,) = (
        at
        for at in range(0, move - 16, 4)
        if struct.unpack_from("<4H", dex, at) == (2, 0, 1, 2)
        and 2 * struct.unpack_from("<I", dex, at + 12)[0] > move - at - 16 > 0
    )
    size = struct.unpack_from("<I", dex, item + 12)[0]
    lists = item + 16 + 2 * (size + size % 2) + 2 * 8
    addr = (move - item - 16) // 2
    # two lists of one clause: count, (1, type, address) twice
    assert dex[lists] == 2 and dex[lists + 3] == dex[lists + 6] == addr
    dex[lists + 3] = dex[lists + 6] = addr - 1
    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    dex[8:12] = struct.pack("<I", zlib.adler32(bytes(dex[12:])))
    path = tmp_path / "tail.dex"
    path.write_bytes(dex)
    text = dexllm.DexKit(str(path)).decompile_method("LLayouts;->handlerInATail()V")
    marker = "  // control enters at a non-instruction offset"
    assert marker in text
    # Whichever copy is written, it has the array and the switch of the block.
    assert text.replace(marker, "") == _layout("handlerInATail")
    assert "{17, 34}" in text and "case 0:" in text


def test_a_loop_test_nothing_comes_to_is_not_written() -> None:
    """It would name ``v2``, which the body declares."""
    text = _layout("neverAgain")
    assert "do {" not in text and "while(true) {" in text
    assert not _out_of_scope(text)


def test_a_nested_try_needs_no_label(texts) -> None:
    assert "block" not in texts["shadowedOuter"]
    assert texts["shadowedOuter"].count("try {") == 2
    assert "block" not in texts["quietInner"]
    assert texts["quietInner"].count("try {") == 3


def test_a_value_a_loop_leaves_needs_no_label(texts) -> None:
    """It is declared before the loop, not in its body."""
    assert "block" not in texts["valueOfLoop"]


def test_a_clause_hands_over_what_its_parameter_cannot_hold(texts) -> None:
    """``catch (IOException v1)`` cannot hold what the inner clause catches,
    and a multi-catch parameter is final."""
    for name in (
        "keptAcrossClauses",
        "keptAcrossMultiCatch",
        "keptAcrossMultiCatches",
    ):
        kept = "Exception" if name == "keptAcrossClauses" else "Throwable"
        assert f"{kept} v1" in texts[name] and "v1 = v1_e;" in texts[name]
        assert "v1 = v1_e1;" in texts[name]


def test_a_value_no_handler_sees_is_not_the_one_it_does(texts) -> None:
    """The first ``const`` is over before the try begins."""
    assert "R.m(1);" in texts["handlerSeesEach"]
    assert not re.search(r"v0\w* = 1;", texts["handlerSeesEach"])


@pytest.mark.parametrize("method, each", [("ifs(I)V", 2), ("tries()V", 3)])
def test_a_long_method_is_not_a_deep_one(method: str, each: int) -> None:
    """1,500 statements one after another; the walk recursed once for each."""
    dk = dexllm.DexKit(str(DATA / "long-methods.dex"))
    text = dk.decompile_method(f"LLong;->{method}")
    assert len(re.findall(r"\bR\.[abc]\(\);", text)) == 1500 * each, text[:200]


def test_a_long_handler_is_not_written_once_per_range() -> None:
    """600 ranges of different types share it: 240,000 calls for its 400."""
    dk = dexllm.DexKit(str(DATA / "long-methods.dex"))
    text = dk.decompile_method("LLong;->shared()V")
    assert "differs" not in text and text.count("catch (") == 600
    assert text.count("R.c();") == 400


def test_the_oracle_tells_a_wrong_layout_apart() -> None:
    """The bodies the issues reported are caught by the comparison."""
    lost_arm = _body(
        "{\n"
        "switch (R.n()) {\ncase 0:\nif (!R.t()) {\nR.m(2);\n}\nbreak;\n"
        "case 1:\nR.m(3);\nbreak;\ncase 2:\nR.m(4);\nbreak;\n"
        "default:\nR.m(1);\n}\nreturn;\n}"
    )
    method = METHODS["ifArmNextCase"]
    assert any(
        _observe(lambda w: _run_bytecode(method, w), *g)
        != _observe(lambda w: _run_java(lost_arm, w), *g)
        for g in INPUTS
    )
    dead = _body(
        "{\nswitch (R.n()) {\ncase 0:\nreturn;\ndefault:\nreturn;\n}\nR.m(1);\n}"
    )
    with pytest.raises(AssertionError, match="unreachable"):
        _completes(dead)


def test_an_initializer_has_no_return(texts) -> None:
    """``return`` is not allowed in ``static { }`` (dexllm#116)."""
    assert "return" not in texts["<clinit>"]


_TOKEN = re.compile(
    r"(?:(\w+): )?(?:\b(if|else|while|do|switch|try|catch)\b|(\{))"
    r"|(\})|R\.m\((\w+)\)|\b((?:break|continue)(?: \w+)?|return|throw)\b"
    r"|\b(case \d+|default):"
)


def _text_skeleton(text: str) -> list[str]:
    body = text[text.index("{") + 1 : text.rindex("}")]
    out = []
    for m in _TOKEN.finditer(body):
        label, word, block, *rest = m.groups()
        if word:
            out.append(f"{label}: {word}" if label else word)
        elif not block:
            out.append(next(x for x in rest if x))
        elif label:  # any other brace belongs to the statement before it
            out.append(f"{label}: {{")
    return out


def _ast_skeleton(node) -> list[str]:
    def head(word: str) -> str:
        return f"{node[1]}: {word}" if node[1] else word

    def body(stmt) -> list[str]:
        return [*_ast_skeleton(stmt), "}"]

    kind = node[0]
    if kind == "BlockStatement":
        inner = [t for s in node[2] for t in _ast_skeleton(s)]
        return [head("{"), *inner, "}"] if node[1] else inner
    if kind == "IfStatement":
        arms = [["if", *body(node[3][0])], *(["else", *body(a)] for a in node[3][1:])]
        return [t for a in arms for t in a]
    if kind == "WhileStatement":
        return [head("while"), *body(node[3])]
    if kind == "DoStatement":
        return [head("do"), *body(node[3]), "while"]
    if kind == "SwitchStatement":
        out = [head("switch")]
        for keys, stmt in node[3]:
            out += ["default" if k is None else f"case {k}" for k in keys]
            out += _ast_skeleton(stmt)
        return [*out, "}"]
    if kind == "TryStatement":
        out = ["try", *body(node[2])]
        for _, stmt in node[3]:
            out += ["catch", *body(stmt)]
        return out
    if kind == "JumpStatement":
        return [f"{node[1]} {node[2]}" if node[2] else node[1]]
    if kind == "ExpressionStatement" and node[1][0] == "MethodInvocation":
        return [node[1][1][1][1]] if node[1][3] == "m" else []
    return {"ReturnStatement": ["return"], "ThrowStatement": ["throw"]}.get(kind, [])


def test_text_and_ast_are_one_layout() -> None:
    """Both emitters render the same plan: every statement, brace, label and
    jump of the text is in the AST, in the same order."""
    dk = dexllm.DexKit(str(DEX))
    labels = 0
    for name in METHODS:
        r = dk.decompile_method_ast(f"LRegions;->{name}()V")
        want = _text_skeleton(r["source"])
        if name == "<clinit>":
            want.append("return")  # `static { }` may not write its last one
        assert _ast_skeleton(r["ast"]["body"]) == want, (name, r["source"])
        labels += sum(": " in t for t in want)
    assert labels >= 3


def test_nothing_is_written_after_a_statement_that_leaves() -> None:
    """A tail copied to every jump that reached it is not also left where it
    was (`return x;` then `return x;`): javac rejects the second."""
    leaves = re.compile(r"\s*(return\b.*|throw .*|break.*|continue.*);$")
    follows = re.compile(r"\s*(\}|case |default:|//|$)")
    seen = 0
    for dex in sorted(DATA.glob("*.dex")):
        dk = dexllm.DexKit(str(dex), lenient=True)
        for m in dk.list_methods():
            lines = dk.decompile_method(m).split("\n")
            for a, b in itertools.pairwise(lines):
                if leaves.match(a):
                    seen += 1
                    assert follows.match(b), (dex.name, m, a, b)
    assert seen > 500


# `T v` as a statement, an initialized one, or a catch parameter.
_DECLARED = re.compile(
    r"(?:^|\()\s*(?!return\b|throw\b)[\w.$\[\]| ]*[\w\]] (v\d+(?:_\w+)?)(?=;| = |\)| /\*)"
)
_NAME = re.compile(r"(?<![\w.$])v\d+(?:_\w+)?\b")

_ANONYMOUS = re.compile(r"\bnew .*\) \{$", re.M)


def _out_of_scope(text: str) -> list[str]:
    """The locals a method names outside the braces that declare them."""
    bad, scopes = [], [set()]  # type: ignore[var-annotated]
    for raw in text.split("\n"):
        line = re.sub(r'"(?:[^"\\]|\\.)*"|//.*', "", raw).strip()
        if line.startswith("}"):
            scopes.pop()
        if line.endswith("{"):
            scopes.append(set())
        at = -1 if line.startswith("} catch") or not line.endswith("{") else -2
        declared = set(_DECLARED.findall(line))
        scopes[at if len(scopes) + at >= 0 else 0] |= declared
        bad += [v for v in _NAME.findall(line) if not any(v in s for s in scopes)]
    return bad


def test_every_variable_is_in_scope_where_it_is_named() -> None:
    """A do-while's test, an ``if`` built from two blocks and a loop's exit all
    named variables their arms or bodies had declared. The body of an anonymous
    class is a scope of its own, and an irreducible method keeps DAD's plan."""
    seen, bad = 0, {}
    for f in sorted(DATA.glob("*.dex")):
        if not all(r["valid"] for r in dexllm.verify(str(f))):
            continue
        dk = dexllm.DexKit(str(f))
        for desc in dk.list_methods():
            text = dk.decompile_method(desc)
            if desc.split("->")[1].split("(")[0] in IRREDUCIBLE or _ANONYMOUS.search(
                text
            ):
                continue
            seen += bool(_NAME.search(text))
            if out := _out_of_scope(text):
                bad[f"{f.name} {desc}"] = out
    assert not bad
    assert seen > 200


def test_a_constant_the_handler_returns_keeps_its_own_type() -> None:
    """dexllm#147: v1 is `const/4 0`, then an `iterator()` once the try is over.
    The handler sees only the constant, so it returns ``false``; merged with the
    later def it returned ``v1_0``, an ``Iterator``."""
    apk = DATA.parent.parent / "test_apk/APK/multiple_locale_appname_test.apk"
    if not apk.exists():
        pytest.skip("no bundled corpus")
    text = dexllm.DexKit(str(apk)).decompile_method(
        "Landroidx/core/content/pm/ShortcutManagerCompat;->pushDynamicShortcut("
        "Landroid/content/Context;Landroidx/core/content/pm/ShortcutInfoCompat;)Z"
    )
    assert text
    assert set(re.findall(r"return (.*);", text)) == {"true", "false"}, text
