"""A `cmp-*` whose result is a number is written as the number (dexllm#95).

DAD writes `a cmp b`, which is not Java. Which of the three comparisons comes
first follows the opcode's NaN bias: `cmpl` answers -1 for a NaN, `cmpg` 1. A
result one `if` tests is still that `if`'s comparison (`branch`).
"""

from __future__ import annotations

import pathlib

import pytest

import dexllm

DEX = pathlib.Path(__file__).parent / "data" / "cmp-value.dex"

# descriptor -> the method's whole text, each run of white space one space
BODIES = {
    "argument(FF)V": (
        "public static void argument(float p1, float p2) { Integer.toString((p1 < "
        "p2 ? -1 : (p1 == p2 ? 0 : 1))); return; }"
    ),
    "branch(F)I": (
        "public static int branch(float p2) { if (CmpValue.f() <= p2) { return 0; "
        "} else { return 1; } }"
    ),
    "calls(F)I": (
        "public static int calls(float p2) { float v0_0 = CmpValue.f(); return "
        "(v0_0 > p2 ? 1 : (v0_0 == p2 ? 0 : -1)); }"
    ),
    "constant(D)I": (
        "public static int constant(double p3) { return (p3 < 1.0 ? -1 : (p3 == 1.0 ? "
        "0 : 1)); }"
    ),
    "greaterD(DD)I": (
        "public static int greaterD(double p1, double p3) { return (p1 < p3 ? -1 : "
        "(p1 == p3 ? 0 : 1)); }"
    ),
    "greaterF(FF)I": (
        "public static int greaterF(float p1, float p2) { return (p1 < p2 ? -1 : "
        "(p1 == p2 ? 0 : 1)); }"
    ),
    "lessD(DD)I": (
        "public static int lessD(double p1, double p3) { return (p1 > p3 ? 1 : (p1 "
        "== p3 ? 0 : -1)); }"
    ),
    "lessF(FF)I": (
        "public static int lessF(float p1, float p2) { return (p1 > p2 ? 1 : (p1 "
        "== p2 ? 0 : -1)); }"
    ),
    "longs(JJ)I": (
        "public static int longs(long p1, long p3) { return (p1 > p3 ? 1 : (p1 == "
        "p3 ? 0 : -1)); }"
    ),
    "twice(JJ)I": (
        "public static int twice(long p2, long p4) { int v0_0 = (p2 > p4 ? 1 : (p2 "
        "== p4 ? 0 : -1)); if (v0_0 >= 0) { return (v0_0 + 3); } else { return (- "
        "v0_0); } }"
    ),
    "chained(JJ)I": (
        "public static int chained(long p2, long p4) { long v2_1 = ((long) (p2 > "
        "p4 ? 1 : (p2 == p4 ? 0 : -1))); long v2_2 = ((long) (v2_1 > p4 ? 1 : "
        "(v2_1 == p4 ? 0 : -1))); long v2_3 = ((long) (v2_2 > p4 ? 1 : (v2_2 == "
        "p4 ? 0 : -1))); return (v2_3 > p4 ? 1 : (v2_3 == p4 ? 0 : -1)); }"
    ),
    "apart(F)I": (
        "public static int apart(float p3) { int v1 = 0; if (CmpValue.f() <= p3) "
        "{ v1 = 1; } return v1; }"
    ),
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DEX))


@pytest.mark.parametrize("name", BODIES)
def test_the_body(name: str, dk) -> None:
    text = dk.decompile_method(f"LCmpValue;->{name}")
    assert " ".join(text.split()) == BODIES[name]
