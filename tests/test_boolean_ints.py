"""A boolean the bytecode computes with is written as the number it is there.

Dalvik has one register type for both. Java has two, and no conversion: a boolean
at an `int` position is `(z ? 1 : 0)`, an `int` at a boolean one is `(i != 0)`,
and `&`, `|`, `^` stay booleans only when both sides are (dexllm#100, dexllm#101).
"""

from __future__ import annotations

import pathlib

import pytest

import dexllm

DEX = pathlib.Path(__file__).parent / "data" / "bool-int.dex"

# descriptor -> the method's whole text, each run of white space one space
BODIES = {
    "andReturn(ZZ)I": (
        "public static int andReturn(boolean p1, boolean p2) { return ((p1 & p2) ? "
        "1 : 0); }"
    ),
    "compound(ZI)Z": (
        "public static boolean compound(boolean p1, int p2) { int v1_1 = ((p1 ? 1 "
        ": 0) & p2); if (v1_1 == 0) { v1_1 = 0; } return (v1_1 != 0); }"
    ),
    "constLike(ZI)I": (
        "public static int constLike(boolean p4, int p5) { int v2 = 0; if (p4) { "
        "v2 = 1; } int v3 = (BoolInt.z() ? 1 : 0); if (p5 != 0) { v3 = v2; } if "
        "(v3 == 0) { return 0; } else { return (v2 & p5); } }"
    ),
    "constLikeEq(ZI)I": (
        "public static int constLikeEq(boolean p4, int p5) { int v2 = 0; if (p4) { "
        "v2 = 1; } int v3 = (BoolInt.z() ? 1 : 0); if (p5 != 0) { v3 = v2; } if "
        "((v3 == 0) || (v2 == p5)) { return 0; } else { return 7; } }"
    ),
    "constLikeTwo(ZI)I": (
        "public static int constLikeTwo(boolean p4, int p5) { int v2 = 0; if (p4) "
        "{ v2 = 1; } int v3 = (BoolInt.z() ? 1 : 0); if (p5 != 0) { v3 = v2; } if "
        "((v3 == 0) || (v2 == 2)) { return 0; } else { return 7; } }"
    ),
    "eqs(ZZI)I": (
        "public static int eqs(boolean p2, boolean p3, int p4) { if (p2 != true) { "
        "if (p2 != p3) { if ((p3 ? 1 : 0) != p4) { return 6; } else { return 5; } "
        "} else { return 4; } } else { return 3; } }"
    ),
    "flags(Ljava/lang/String;Z)Z": (
        "public static boolean flags(String p2, boolean p3) { return (((false | "
        "p2.isEmpty()) | p3) ^ true); }"
    ),
    "intAtBool(I)I": (
        "public static int intAtBool(int p3) { int v0 = 0; if (p3 != 0) { v0 = 1; "
        "if (p3 > 0) { v0 = 2; } } return (BoolInt.takeZ((v0 != 0)) + v0); }"
    ),
    "intParamAtBool(I)Z": (
        "public static boolean intParamAtBool(int p1) { BoolInt.takeZ((p1 != 0)); "
        "return (p1 != 0); }"
    ),
    "lez(Z)I": (
        "public static int lez(boolean p1) { if ((p1 ? 1 : 0) <= 0) { return 4; } "
        "else { return 3; } }"
    ),
    "orTwo(Ljava/lang/String;)I": (
        "public static int orTwo(String p1) { return ((p1.isEmpty() ? 1 : 0) | 2); }"
    ),
    "positions(Z[I)I": (
        "public static int positions(boolean p3, int[] p4) { int v0_0 = "
        "BoolInt.takeI((p3 ? 1 : 0)); BoolInt.num = (p3 ? 1 : 0); p4[(p3 ? 1 : 0)] "
        "= v0_0; p4[v0_0] = (p3 ? 1 : 0); int[] v1_0 = new int[(p3 ? 1 : 0)]; "
        "switch ((p3 ? 1 : 0)) { case 1: return (- (p3 ? 1 : 0)); default: return "
        "(v0_0 + v1_0.length); } }"
    ),
    "shift(ZJ)J": (
        "public static long shift(boolean p2, long p3) { return (p3 << (p2 ? 1 : 0)); }"
    ),
    "xorMerge(I)I": (
        "public static int xorMerge(int p2) { int v0_0; if (p2 == 0) { v0_0 = 5; } "
        "else { v0_0 = ((BoolInt.z() ^ true) ? 1 : 0); } return (v0_0 + 3); }"
    ),
    "byteOrFlag(ZB)I": (
        "public static int byteOrFlag(boolean p1, byte p2) { int v4 = p2; int v0 "
        "= p2; if (p1) { v4 = BoolInt.takeI(5); if (p2 != 0) { v0 = (BoolInt.z() "
        "? 1 : 0); } } BoolInt.takeI(v4); return v0; }"
    ),
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DEX))


@pytest.mark.parametrize("name", BODIES)
def test_the_body(name: str, dk) -> None:
    text = dk.decompile_method(f"LBoolInt;->{name}")
    assert " ".join(text.split()) == BODIES[name]
