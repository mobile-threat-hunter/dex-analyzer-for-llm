"""A jump that a bare `break` / `continue` cannot express is labeled (dexllm#139, dexllm#141).

DAD's Java has no labeled jump. A `break` names the innermost loop, so a loop
exit written inside a `switch` nested in the loop left only the switch, and the
code after the switch ran instead of the loop exit (dexllm#139). dexllm#138
added `continue` for a back edge to the innermost loop's header; a back edge to
an OUTER loop's header was still written as nothing, so it fell through into
whatever came next (dexllm#141). Both are now written with a label on the loop
they name -- `loopN: while (...)` and `break loopN;` / `continue loopN;` -- in
the text and in the AST, whose statement nodes already carried a label slot.

Fixtures: ``tests/data/labeled-jumps.smali`` (packed-switch shapes, which d8
does not produce from a small Java switch; ``issue()`` is the dexllm#139 issue
body verbatim) and ``tests/data/labeled-jumps-java.java`` (javac + d8).
"""

from __future__ import annotations

import collections
import pathlib
import re
import shutil
import subprocess

import pytest
from conftest import require_corpus_shape

import dexllm

DATA = pathlib.Path(__file__).parent / "data"
SMALI = DATA / "labeled-jumps.dex"
JAVA = DATA / "labeled-jumps-java.dex"
DEBUG = DATA / "labeled-jumps-debug.dex"
CORPUS = pathlib.Path(__file__).parent.parent / "test_apk" / "APK"

BODIES = {
    # Its `break loop0;` went when v0's scope was checked: the text after the
    # loop read a variable declared in it.
    (SMALI, "LT;->issue()V"): [
        "while(true) {",
        "int v0 = T.n();",
        "switch (v0) {",
        "case 1:",
        "T.a();",
        "continue;",
        "case 2:",
        "if (!T.t(v0)) {",
        "continue;",
        "}",
        "T.add(v0);",
        "return;",
        "default:",
        "T.b();",
        "return;",
        "}",
        "}",
    ],
    (SMALI, "LT;->pretest()V"): [
        "loop0: while (T.c()) {",
        "int v0_1 = T.n();",
        "switch (v0_1) {",
        "case 1:",
        "T.a();",
        "break;",
        "case 2:",
        "if (T.t(v0_1)) {",
        "break loop0;",
        "}",
        "T.b();",
        "break;",
        "default:",
        "T.b();",
        "}",
        "}",
        "T.a();",
        "return;",
    ],
    (SMALI, "LT;->doSwitch()V"): [
        "int v0;",
        "do {",
        "v0 = T.n();",
        "switch (v0) {",
        "case 1:",
        "T.a();",
        "break;",
        "case 2:",
        "if (T.t(v0)) {",
        "T.add(v0);",
        "return;",
        "} else {",
        "T.b();",
        "break;",
        "}",
        "default:",
        "T.b();",
        "break;",
        "}",
        "} while(T.c());",
        "T.add(v0);",
        "return;",
    ],
    # The statement path: the case's last statement leaves the loop, and no
    # dead `break;` follows it (DAD wrote `break; break;`).
    (SMALI, "LT;->pretestGoto()V"): [
        "loop0: while (T.c()) {",
        "int v0_1 = T.n();",
        "switch (v0_1) {",
        "case 1:",
        "T.a();",
        "break;",
        "case 2:",
        "T.add(v0_1);",
        "break loop0;",
        "default:",
        "T.b();",
        "}",
        "}",
        "T.a();",
        "return;",
    ],
    (SMALI, "LT;->switchOuterContinue()V"): [
        "loop0: while (T.c()) {",
        "while(true) {",
        "int v0_1 = T.n();",
        "if (v0_1 == 0) {",
        "break;",
        "}",
        "switch (v0_1) {",
        "case 1:",
        "T.a();",
        "break;",
        "case 2:",
        "T.add(v0_1);",
        "continue loop0;",
        "default:",
        "T.b();",
        "}",
        "}",
        "T.b();",
        "}",
        "return;",
    ],
    (JAVA, "LLabeledJumps;->outerContinue()V"): [
        "loop0: while (LabeledJumps.c()) {",
        "int v0_1 = LabeledJumps.n();",
        "while (LabeledJumps.d()) {",
        "if (!LabeledJumps.t(v0_1)) {",
        "LabeledJumps.a();",
        "} else {",
        "continue loop0;",
        "}",
        "}",
        "LabeledJumps.b();",
        "}",
        "LabeledJumps.f();",
        "return;",
    ],
    (JAVA, "LLabeledJumps;->outerContinueFromSwitch()V"): [
        "loop0: while (LabeledJumps.c()) {",
        "while (LabeledJumps.d()) {",
        "int v0_1 = LabeledJumps.n();",
        "if (v0_1 == 1) {",
        "LabeledJumps.a();",
        "} else {",
        "if (v0_1 != 2) {",
        "LabeledJumps.b();",
        "} else {",
        "continue loop0;",
        "}",
        "}",
        "LabeledJumps.e();",
        "}",
        "LabeledJumps.f();",
        "}",
        "LabeledJumps.g();",
        "return;",
    ],
    # Labels are numbered in the order the walk first needs one.
    (JAVA, "LLabeledJumps;->threeLevels()V"): [
        "loop1: while (LabeledJumps.c()) {",
        "loop0: while (LabeledJumps.d()) {",
        "while (LabeledJumps.e()) {",
        "if (!LabeledJumps.t(1)) {",
        "if (!LabeledJumps.t(2)) {",
        "LabeledJumps.f();",
        "} else {",
        "continue loop0;",
        "}",
        "} else {",
        "continue loop1;",
        "}",
        "}",
        "LabeledJumps.g();",
        "}",
        "LabeledJumps.h();",
        "}",
        "LabeledJumps.a();",
        "return;",
    ],
}

# Controls: nothing here needs a label, so nothing gets one.
UNLABELED = [
    (SMALI, "LT;->noLoop(I)V"),
    (JAVA, "LLabeledJumps;->bareJumps()V"),
    (JAVA, "LLabeledJumps;->switchBreak()V"),  # d8 made the switch an if chain
]

_LABEL = re.compile(r"\bloop\d+\b")
_JUMP = re.compile(r"\b(break|continue) (loop\d+);")
_ANY_JUMP = re.compile(r"\b(break|continue)(?: (\w+))?;")
_HEADER = re.compile(r"^\s*(loop\d+): (?:while|do)\b")


@pytest.fixture(scope="module")
def kits():
    return {f: dexllm.DexKit(str(f)) for f in (SMALI, JAVA, DEBUG)}


def _body(text: str) -> list[str]:
    lines = [s.strip() for s in text.split("\n") if s.strip()]
    return lines[2:-1]  # signature, `{` ... `}`


@pytest.mark.parametrize("key", sorted(BODIES, key=lambda k: k[1]), ids=lambda k: k[1])
def test_the_body_is_pinned(kits, key) -> None:
    fixture, method = key
    assert _body(kits[fixture].decompile_method(method)) == BODIES[key]


@pytest.mark.parametrize("key", UNLABELED, ids=lambda k: k[1])
def test_no_label_where_a_bare_jump_suffices(kits, key) -> None:
    fixture, method = key
    text = kits[fixture].decompile_method(method)
    assert not _LABEL.search(text), text


def _all_methods(kits):
    for fixture, cls in (
        (SMALI, "LT;"),
        (JAVA, "LLabeledJumps;"),
        (DEBUG, "LLabeledJumpsDebug;"),
    ):
        for m in kits[fixture].list_class_methods(cls):
            yield fixture, m


def test_every_label_encloses_its_jumps(kits) -> None:
    """A labeled jump names a loop it is inside; a label names a loop that is
    jumped to (none is written for nothing)."""
    jumps = 0
    for fixture, m in _all_methods(kits):
        text = kits[fixture].decompile_method(m)
        open_labels: list[tuple[str, int]] = []
        used = collections.Counter()
        depth = 0
        for line in text.split("\n"):
            for _, lab in _JUMP.findall(line):
                assert lab in [x for x, _ in open_labels], (m, line, text)
                used[lab] += 1
                jumps += 1
            depth -= line.count("}")
            while open_labels and open_labels[-1][1] > depth:
                open_labels.pop()
            h = _HEADER.match(line)
            if h:
                open_labels.append((h.group(1), depth + 1))
            depth += line.count("{")
        declared = set(re.findall(r"(loop\d+): (?:while|do)", text))
        assert declared == set(used), (m, text)
    assert jumps >= 7


def _ast_jumps(node, acc):
    if isinstance(node, list):
        if node and node[0] == "JumpStatement":
            acc[f"{node[1]} {node[2] or ''}".rstrip()] += 1
        if (
            node
            and node[0]
            in ("WhileStatement", "DoStatement", "SwitchStatement", "BlockStatement")
            and node[1] is not None
        ):
            acc[f"label {node[1]}"] += 1
        for x in node:
            _ast_jumps(x, acc)
    return acc


def _text_jumps(text):
    # Bare jumps too: a dead `break` after a labeled one is a disagreement.
    acc = collections.Counter(
        f"{k} {lab}".rstrip() for k, lab in _ANY_JUMP.findall(text)
    )
    acc.update(
        f"label {lab}" for lab in re.findall(r"(\w+): (?:while|do|switch|\{)", text)
    )
    return acc


def test_text_and_ast_name_the_same_labels(kits) -> None:
    labeled = 0
    for fixture, m in _all_methods(kits):
        r = kits[fixture].decompile_method_ast(m)
        if not r["ast"]:
            continue
        t = _text_jumps(r["source"])
        assert _ast_jumps(r["ast"]["body"], collections.Counter()) == t, m
        labeled += bool(t)
    assert labeled >= 7


def test_the_ast_uses_the_existing_label_slots(kits) -> None:
    """DAD's statement nodes carry a label slot it always leaves null: a loop's
    second element, a jump's third."""
    body = kits[SMALI].decompile_method_ast("LT;->pretest()V")["ast"]["body"]
    found = []

    def walk(n):
        if isinstance(n, list):
            if n and n[0] in ("WhileStatement", "JumpStatement"):
                found.append(n[:3] if n[0] == "JumpStatement" else n[:2])
            for x in n:
                walk(x)

    walk(body)
    assert ["WhileStatement", "loop0"] in found
    assert ["JumpStatement", "break", "loop0"] in found
    assert ["JumpStatement", "break", None] in found  # the case's own break


def test_javac_accepts_every_label(kits, tmp_path) -> None:
    """javac rejects a jump to a label that does not enclose it, a label on a
    non-loop for `continue`, and a statement a jump makes unreachable."""
    if not shutil.which("javac"):
        pytest.skip("no javac")
    (tmp_path / "out").mkdir()
    src = []
    for fixture, cls, name in (
        (SMALI, "LT;", "T"),
        (JAVA, "LLabeledJumps;", "LabeledJumps"),
    ):
        p = tmp_path / f"{name}.java"
        p.write_text(kits[fixture].decompile_class(cls))
        src.append(str(p))
    r = subprocess.run(
        ["javac", "-XDshould-stop.ifError=FLOW", "-d", str(tmp_path / "out"), *src],
        capture_output=True,
        text=True,
    )
    errors = re.findall(r"error: (.*)", r.stderr)
    assert errors == [], r.stderr


def test_the_fixture_verifies() -> None:
    for f in (SMALI, JAVA, DEBUG):
        assert all(r["valid"] for r in dexllm.verify(str(f))), f


def test_an_outer_continue_in_a_folded_if_is_kept(kits) -> None:
    """An ``if`` whose one branch jumps back to an OUTER header, beside a follow
    on the other: DAD's swap lost the jump and left the ``if`` empty. Reduced
    from fuzz seed 8; the shape needs ``d8 --debug``, hence the separate dex.
    Since dexllm#142 the inner loop's test leaves it first, so the header the
    ``continue`` names is the innermost one again."""
    text = kits[DEBUG].decompile_method("LLabeledJumpsDebug;->swapOuterHead()V")
    lines = [s.strip() for s in text.split("\n") if s.strip()]
    start = lines.index("while(true) {")
    assert lines[start : start + 25] == [
        "while(true) {",
        "if (!LabeledJumpsDebug.c()) {",
        "v16 = 17;",
        "} else {",
        "int v0_3 = 0;",
        "while(true) {",
        "v16 = 17;",
        "if (v0_3 >= LabeledJumpsDebug.n()) {",
        "break;",
        "}",
        "LabeledJumpsDebug.h(3);",
        "if (!LabeledJumpsDebug.c()) {",
        "v0_3++;",
        "} else {",
        "return;",
        "}",
        "}",
        "if (!LabeledJumpsDebug.c()) {",
        "continue;",
        "}",
        "}",
        "if (LabeledJumpsDebug.c()) {",
        "break;",
        "}",
        "}",
    ], text


def test_a_corpus_switch_exit_is_labeled() -> None:
    """``FlvExtractor.read``: dexllm#139 named it; its loop exit from inside a
    switch case read as leaving only the switch."""
    apk = CORPUS / "com.example.android.tvleanback.apk"
    desc = "Lcom/google/android/exoplayer2/extractor/flv/FlvExtractor;"
    if not apk.exists():
        pytest.skip("no bundled corpus")
    dk = dexllm.DexKit(str(apk))
    present = desc in dk.list_classes()
    require_corpus_shape(
        present, "FlvExtractor in tvleanback", "the corpus lost its sample"
    )
    text = dk.decompile_method(
        f"{desc}->read(Lcom/google/android/exoplayer2/extractor/ExtractorInput;Lcom/google/android/exoplayer2/extractor/PositionHolder;)I"
    )
    assert "loop0: while(true) {" in text, text
    assert "break loop0;" in text, text
