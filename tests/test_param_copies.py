"""A copy of a parameter keeps the value the parameter had.

RegisterPropagation counts a parameter, and a cast of one, as a constant, and a
constant may go anywhere. The register can be written again before the copy is
read (`int t = b; b = a; a = t;`), and the swap then lost one of its values.
"""

from __future__ import annotations

import pathlib

import pytest

import dexllm

DEX = pathlib.Path(__file__).parent / "data" / "param-copies.dex"

SWAP = ["int v1 = {b};", "{b} = {a};", "{a} = v1;"]
LINES = {
    "branch(III)I": [x.format(a="p2", b="p3") for x in SWAP],
    "loop(III)I": [x.format(a="p2", b="p3") for x in SWAP],
    "handler(II)I": [x.format(a="p3", b="p4") for x in SWAP],
    "first(II)I": ["int v1 = p3;", "p3 += 7;", "return (p3 - v1);"],
    "cast(Ljava/lang/Object;Ljava/lang/Object;I)V": [
        "String v0_1 = ((String) p2);",
        "p2 = p3;",
        "Copies.put(v0_1, p2);",
    ],
    "unwritten(II)I": ["Copies.f();", "return Copies.use(p2, p3);"],
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DEX))


@pytest.mark.parametrize("name", LINES)
def test_the_copy_is_taken_before_the_write(name: str, dk) -> None:
    text = dk.decompile_method(f"LCopies;->{name}")
    wanted = LINES[name]
    assert [ln.strip() for ln in text.split("\n") if ln.strip() in wanted] == wanted


def test_a_string_used_on_both_sides_is_loaded_in_the_try(dk) -> None:
    """One use sees the same handler as the load; the other does not."""
    text = dk.decompile_method("LCopies;->stringTwice()V")
    body, after = text.split("try {")[1].split("catch (OutOfMemoryError")
    assert 'v0 = "x";' in body
    assert "Copies.two(v0, v0);" in body
    assert "Copies.two(v0, v0);" in after


def test_an_exception_kept_in_a_parameter_is_assigned_to_it(dk) -> None:
    """The clause binds a name of its own; it cannot bind the parameter's."""
    text = dk.decompile_method("LCopies;->caughtInAParameter(Ljava/lang/Object;)V")
    clause = text.split("catch (RuntimeException ")[1]
    name = clause.split(")")[0]
    assert name != "p1"
    assert f"p1 = {name};" in clause
    assert "Copies.same(p1, p1);" in clause.split("}")[1]
