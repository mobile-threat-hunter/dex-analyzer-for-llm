"""A do-while prints the condition the bytecode LOOPS on (dexllm#140).

``} while (cond)`` repeats while ``cond`` holds, so the condition written must
be the latch test's back-edge branch. DAD's writer (``writer.py:271``) printed
the latch test as compiled, and a latch whose TRUE branch leaves the loop -- an
``if-eq`` that exits, the XmlPullParser ``START_TAG || END_DOCUMENT`` idiom --
came out inverted. ``NegateLatchToBackEdge`` negates and swaps such a latch, the
pretest rule applied to the latch, in both emitters.

The fixture is authored smali (``tests/data/latch-polarity.smali``).
"""

from __future__ import annotations

import collections
import pathlib
import re

import pytest

import dexllm

DATA = pathlib.Path(__file__).parent / "data"
FIXTURE = DATA / "latch-polarity.dex"
CORPUS = pathlib.Path(__file__).parent.parent / "test_apk" / "APK"

WHILE = {
    "exitOnEq(I)V": "} while(P.n() != p1);",
    "loopOnNe(I)V": "} while(P.n() != p1);",  # control: written as compiled
    "exitOnZero()V": "} while(P.n() != 0);",
    "exitOnEither()V": "} while((v0 != 2) && (v0 != 1));",
    # A try at the loop header: CatchStruct remaps the latch's back edge to the
    # TryBlock. Only the POLARITY is pinned -- the method is still mis-structured
    # (its `p2--` is written after the loop), the dexllm#122 try-at-loop-header
    # residual, so a fix of that must be free to change the rest.
    "tryHeadExit(I)V": "} while(p2 != 0);",
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(FIXTURE))


@pytest.mark.parametrize("method", sorted(WHILE))
def test_the_do_while_tests_the_back_edge(dk, method):
    text = dk.decompile_method(f"LP;->{method}")
    lines = [s.strip() for s in text.split("\n") if s.strip().startswith("} while(")]
    assert lines == [WHILE[method]], text


def _ops(node, acc):
    if isinstance(node, list):
        if node and node[0] == "BinaryInfix" and len(node) == 3:
            acc[node[2]] += 1
        for x in node:
            _ops(x, acc)
    return acc


def _do_cond(node):
    if isinstance(node, list):
        if node and node[0] == "DoStatement":
            return node[2]
        for x in node:
            r = _do_cond(x)
            if r is not None:
                return r
    return None


@pytest.mark.parametrize("method", sorted(WHILE))
def test_the_ast_tests_the_same_way(dk, method):
    """The AST's DoStatement condition carries the same operators as the text.

    Both emitters call the helper on their own graph, so dropping it from one
    leaves the other inverted on its own.
    """
    ast = dk.decompile_method_ast(f"LP;->{method}", include_source=False)["ast"]
    cond = _do_cond(ast["body"])
    assert cond is not None
    want = collections.Counter(re.findall(r"!=|==|<=|>=|&&|\|\||<|>", WHILE[method]))
    assert _ops(cond, collections.Counter()) == want


def test_a_negated_latch_still_reads_as_the_bytecode_runs(dk):
    """The swap moves the branches with the negation: the body is unchanged.

    The exit follows the loop, so no statement of the body may move after it.
    """
    text = dk.decompile_method("LP;->exitOnEq(I)V")
    body = [s.strip() for s in text.split("\n") if s.strip()]
    assert body[body.index("do {") :] == [
        "do {",
        "P.a();",
        "} while(P.n() != p1);",
        "return;",
        "}",
    ]


def test_the_xml_parser_idiom_on_the_corpus():
    """``ColorStateListInflaterCompat`` skips to the first START_TAG."""
    for apk in sorted(CORPUS.glob("*.apk")):
        try:
            kit = dexllm.DexKit(str(apk))
        except RuntimeError:
            continue
        cls = "Landroid/support/v4/content/res/ColorStateListInflaterCompat;"
        if kit.locate_class_dex(cls) < 0:
            continue
        text = kit.decompile_class(cls)
        assert "} while((v1 != 2) && (v1 != 1));" in text
        assert "} while((v1 == 2) || (v1 == 1));" not in text
        return
    pytest.skip("no APK bundles ColorStateListInflaterCompat")
