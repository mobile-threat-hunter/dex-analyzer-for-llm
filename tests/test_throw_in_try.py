"""What a throwing expression that is not a call does near a try.

A cast, a division, an array or field read and a class literal throw too. Moved
over the edge of a try, one is caught by another handler than the bytecode's;
dropped because nothing reads its value, it is not caught at all.
"""

from __future__ import annotations

import pathlib
import re

import pytest

import dexllm

DEX = pathlib.Path(__file__).parent / "data" / "throw-in-try.dex"

# The expression each method's clause is there for.
INSIDE = {
    "div": "(p0 / p1)",
    "length": "p0.length",
    "element": "p0[p1]",
    "field": "p0.g",
    "statik": "ThrowInTry.count",
    "cast": "((String) p0)",
    "array": "new int[p1]",
    "instance": "(p0 instanceof ThrowInTry.Other)",
    "clazz": "= ThrowInTry.Other;",
    "unused": "(p0 / p1)",
}


@pytest.fixture(scope="module")
def texts() -> dict[str, str]:
    dk = dexllm.DexKit(str(DEX))
    return {
        m.split("->")[1].split("(")[0]: dk.decompile_method(m)
        for m in dk.list_methods()
        if m.startswith("LThrowInTry;")
    }


def _parts(text: str) -> tuple[str, str, str]:
    """Return what is before, in and after the one try body."""
    before, rest = text.split("try {")
    body, after = rest.split("} catch (")
    return before, body, after


@pytest.mark.parametrize("name", sorted(INSIDE))
def test_a_throwing_expression_stays_in_its_try(name: str, texts) -> None:
    before, body, after = _parts(texts[name])
    assert INSIDE[name] in body, texts[name]
    assert INSIDE[name] not in before + after


def test_one_before_the_try_stays_before_it(texts) -> None:
    before, body, _ = _parts(texts["before"])
    assert "(p0 / p1)" in before
    assert "/" not in body


def test_one_no_clause_sees_goes_where_it_is_used(texts) -> None:
    """A clause for something else is no reason to keep the value apart."""
    _, body, after = _parts(texts["unseen"])
    assert "return Integer.bitCount((p1 / p2));" in after
    assert "/" not in body


def test_another_packages_error_is_one_too(texts) -> None:
    """``count`` is static: reading it can run an initializer."""
    before, body, after = _parts(texts["foreign"])
    assert "= ThrowInTry.count;" in body
    assert "count" not in before + after


def test_a_cast_used_before_and_in_the_try_is_one(texts) -> None:
    before, body, _ = _parts(texts["shared"])
    assert before.count("((java.util.Set) p3)") == 1
    assert "(java.util.Set)" not in body


def test_a_field_of_this_does_not_throw(texts) -> None:
    assert "return Integer.bitCount(this.g);" in _parts(texts["own"])[1]


HEADER = (
    pathlib.Path(__file__).parents[1]
    / "vendor/dexkit_core/Core/third_party/slicer/export/slicer/dex_instruction_list.h"
)
# Neither emitter writes these, so a try around one alone runs nothing.
UNWRITTEN = {
    "monitor-enter",
    "monitor-exit",
    "const-method-handle",
    "const-method-type",
}
# The divisor is written in the instruction, and is not zero: these cannot throw.
BY_A_CONSTANT = {"div-int/lit16", "div-int/lit8", "rem-int/lit16", "rem-int/lit8"}


def _throwing_opcodes() -> set[str]:
    """Read slicer's table for what throws and is not an invoke."""
    rows = re.findall(r'V\(0x\w+, \w+, "([^"]+)", (.*?)\\?\n', HEADER.read_text())
    return {
        name
        for name, flags in rows
        if "kThrow" in flags
        and not name.startswith("invoke-")
        and not name.endswith("-quick")
    }


def test_every_opcode_that_throws_keeps_its_handler() -> None:
    dk = dexllm.DexKit(str(DEX.with_name("throwing-opcodes.dex")))
    kept = {}
    for m in dk.list_methods():
        name = m.split("->")[1].split("(")[0]
        text = dk.decompile_method(m)
        if m.startswith("LThrowing;->") and name not in ("u", "h"):
            opcode = name.replace("__", "/").replace("_", "-")
            _, body, after = _parts(text)
            kept[opcode] = (body.strip(), "h();" in after)
    assert set(kept) == _throwing_opcodes() - UNWRITTEN
    assert [o for o, (_, handled) in kept.items() if not handled] == []
    assert {o for o, (body, _) in kept.items() if not body} == BY_A_CONSTANT


def test_a_string_is_loaded_in_the_try_that_covers_it() -> None:
    dk = dexllm.DexKit(str(DEX.with_name("throwing-opcodes.dex")))
    text = dk.decompile_method("LThrowing;->const_string()V")
    assert '= "text";' in _parts(text)[1]


@pytest.mark.parametrize("name", ["one", "two", "between", "three", "loop"])
def test_a_synchronized_body_reaches_the_clause_around_it(name: str) -> None:
    """However many monitors' own handlers are in between."""
    dk = dexllm.DexKit(str(DEX.with_name("synchronized-in-try.dex")))
    (m,) = (m for m in dk.list_methods() if f"->{name}(" in m)
    _, body, after = _parts(dk.decompile_method(m))
    assert "SynchronizedInTry.io();" in body
    assert "SynchronizedInTry.say(7)" in after


@pytest.mark.parametrize("name", ["two", "three"])
def test_a_monitor_nothing_reads_is_not_kept(name: str) -> None:
    dk = dexllm.DexKit(str(DEX.with_name("synchronized-in-try.dex")))
    (m,) = (m for m in dk.list_methods() if f"->{name}(" in m)
    assert not re.search(r"SynchronizedInTry\.[abc]\b", dk.decompile_method(m))


@pytest.mark.parametrize(
    "name, check, call",
    [
        ("castFirst", "((String) p1);", 'use("k")'),
        ("divFirst", "(p0 / p1);", "p2.hashCode()"),
    ],
)
def test_a_check_that_may_throw_stays_ahead_of_a_call(name, check, call, texts) -> None:
    """The call runs only when the cast or the division did not throw."""
    assert -1 < texts[name].find(check) < texts[name].find(call), texts[name]


def test_a_call_stays_ahead_of_a_check_that_may_throw(texts) -> None:
    text = texts["divSecond"]
    assert -1 < text.find("p2.hashCode()") < text.find("(p0 / p1)"), text


def test_a_call_in_a_loop_is_not_moved_out_of_it(texts) -> None:
    text = texts["last"]
    assert -1 < text.find("p1.next();") < text.find("} while("), text
    assert re.search(r"return v\w+;", text)


def test_a_call_is_not_moved_past_a_division() -> None:
    dk = dexllm.DexKit(str(DEX))
    (m,) = (m for m in dk.list_methods() if "->divTwice(" in m)
    text = dk.decompile_method(m)
    assert 0 < text.index(".hashCode()") < text.index("(p0 / p1)")
