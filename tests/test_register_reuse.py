"""Values that share a register keep a type each (dexllm#103, dexllm#104).

A write nothing reads, or a parameter's register taken over by another value,
decided the type of a variable it has nothing to do with.
"""

from __future__ import annotations

import pathlib

import pytest

import dexllm

DEX = pathlib.Path(__file__).parent / "data" / "register-reuse.dex"

# descriptor -> the method's whole text, each run of white space one space
BODIES = {
    "apart(Ljava/lang/String;)I": (
        "public static int apart(String p2) { int vtmp1; try { vtmp1 = "
        "p2.length(); } catch (IllegalStateException v1) { v1.getMessage(); return "
        "0; } try { int v0_0 = vtmp1; Integer.bitCount(v0_0); return v0_0; } catch "
        "(Error v1) { v1.getMessage(); return 0; } }"
    ),
    "bothWidths(IJ)I": (
        "public static int bothWidths(int p3, long p4) { int v0; do { if (p3 == 0) "
        "{ v0 = p4; } else { v0 = p3; } p4 = v0; p3 = (v0 + 1); } while(p3 <= 0); "
        "return v0; }"
    ),
    "caughtIntoInt(I)I": (
        "public static int caughtIntoInt(int p2) { try { Integer.bitCount(p2); } "
        "catch (IllegalStateException v0_3) { } int v0 = 7; if (p2 <= 0) { v0 = "
        "p2; } return v0; }"
    ),
    "caughtIntoParam(II)I": (
        "public static int caughtIntoParam(int p1, int p2) { try { "
        "Integer.bitCount(p1); } catch (IllegalStateException v2_4) { } "
        "Integer.bitCount(7); return 7; }"
    ),
    "constOrElement(Z[D)D": (
        "public static double constOrElement(boolean p4, double[] p5) { double v0 "
        "= 0.0; if (p4) { v0 = p5[0]; } return v0; }"
    ),
    "deadIntoParam(ZII)Z": (
        "public static boolean deadIntoParam(boolean p1, int p2, int p3) { try { "
        "int v1_6 = (p2 / p3); return true; } catch (ArithmeticException v2_7) { "
        "return false; } }"
    ),
    "deadMove(ZZ)Z": (
        "public static boolean deadMove(boolean p5, boolean p6) { boolean v0 = "
        "false; if (p5) { v0 = true; } boolean v1 = Reuse.flag(); if (p6) { v1 = "
        "v0; } Reuse.use(v1); return v1; }"
    ),
    "deadMoveB(ZZ[B)V": (
        "public static void deadMoveB(boolean p5, boolean p6, byte[] p7) { byte v0 "
        "= 5; if (p5) { v0 = 127; } byte v1 = p7[0]; if (p6) { v1 = v0; } "
        "Byte.valueOf(v1); return; }"
    ),
    "deadWrite(ZI)V": (
        "public static void deadWrite(boolean p2, int p3) { int v0_0 = 200; if "
        "(p2) { v0_0 = 127; } Integer.bitCount(v0_0); return; }"
    ),
    "deadWriteCall(ZI)V": (
        "public static void deadWriteCall(boolean p2, int p3) { int v0_0 = "
        "Integer.bitCount(p3); Math.max(v0_0, v0_0); return; }"
    ),
    "deadWriteOne(ZI)V": (
        "public static void deadWriteOne(boolean p2, int p3) { Math.max(200, 200); "
        "return; }"
    ),
    "deadWriteRef(ZI)V": (
        "public static void deadWriteRef(boolean p2, int p3) { int v0_0 = 200; if "
        "(p2) { v0_0 = 127; } Integer.bitCount(v0_0); return; }"
    ),
    "flagIntoParam(ZLjava/lang/String;)Z": (
        "public static boolean flagIntoParam(boolean p2, String p3) { if (!p2) { "
        "boolean v0_1; if (p3.length() != 0) { v0_1 = false; } else { v0_1 = true; "
        "} p2 = v0_1; } p3.length(); return p2; }"
    ),
    "flagsBesideObject(Ljava/lang/String;)V": (
        "public void flagsBesideObject(String p4) { boolean v2; if (p4 == null) { "
        "v2 = false; } else { v2 = true; } Reuse.use(v2); this.adapter.clear(); "
        "this.adapter.clear(); return; }"
    ),
    "liveMove(ZZ)Z": (
        "public static boolean liveMove(boolean p5, boolean p6) { boolean v0 = "
        "false; if (p5) { v0 = true; } boolean v1 = Reuse.flag(); if (p6) { v1 = "
        "v0; } Reuse.use(v1); return v1; }"
    ),
    "liveMoveB(ZZ[B)V": (
        "public static void liveMoveB(boolean p5, boolean p6, byte[] p7) { byte v0 "
        "= 5; if (p5) { v0 = 127; } byte v1 = p7[0]; if (p6) { v1 = v0; } "
        "Byte.valueOf(v1); return; }"
    ),
    "loopByte(I)V": (
        "public static void loopByte(int p2) { short v0 = 200; do { "
        "Integer.bitCount(v0); v0 = ((byte) v0); } while(v0 == 0); return; }"
    ),
    "merged(Z)Z": (
        "public boolean merged(boolean p2) { if (p2) { p2 = "
        "this.adapter.isEmpty(); } return p2; }"
    ),
    "narrowKept(BB)B": (
        "public static byte narrowKept(byte p0, byte p1) { if (p0 < 0) { p0 = p1; "
        "} return ((byte) (p0 & p1)); }"
    ),
    "nullLoop(Z)V": (
        "public static void nullLoop(boolean p3) { Object v1 = null; do { "
        "Reuse.takeList(((java.util.List) v1)); v1 = null; } while(p3); "
        "Reuse.takeText(((String) null)); return; }"
    ),
    "nulls(Z)V": (
        "public static void nulls(boolean p3) { if (p3) { "
        "Reuse.takeList(((java.util.List) null)); } Reuse.takeText(((String) "
        "null)); return; }"
    ),
    "one(Z)Ljava/lang/Object;": (
        "public Object one(boolean p2) { java.util.List v2_0 = this.adapter; if "
        "(v2_0 != null) { v2_0.clear(); } return v2_0; }"
    ),
    "oneLong(J)J": (
        "public static long oneLong(long p4) { long v0_0 = (p4 + p4); "
        "Long.toString(v0_0).length(); return v0_0; }"
    ),
    "reused(Z)I": (
        "public int reused(boolean p2) { java.util.List v2_0 = this.adapter; "
        "v2_0.size(); return v2_0.hashCode(); }"
    ),
    "staleFlag(ZI)I": (
        "public static int staleFlag(boolean p3, int p4) { Reuse.use(p3); int v0_1 "
        "= p4; if (p4 != 0) { v0_1 = 1; } return (v0_1 + 3); }"
    ),
    "staleLong(JI)I": (
        "public static int staleLong(long p3, int p5) { Long.toString(p3); int "
        "v0_1 = p5; if (p5 != 0) { v0_1 = 5; } Integer.bitCount(v0_1); return "
        "v0_1; }"
    ),
    "takeList(Ljava/util/List;)V": (
        "public static void takeList(java.util.List p0) { return; }"
    ),
    "takeText(Ljava/lang/String;)V": (
        "public static void takeText(String p0) { return; }"
    ),
    "unsigned(B)I": (
        "public static int unsigned(byte p0) { int v1 = p0; if (p0 < 0) { v1 = (p0 "
        "+ 256); } return v1; }"
    ),
    "unsignedCaught(S)I": (
        "public static int unsignedCaught(short p0) { try { Integer.bitCount(p0); "
        "return (p0 + 7); } catch (IllegalStateException v0_3) { return 74565; } }"
    ),
    "unsignedLoop(C)I": (
        "public static int unsignedLoop(char p0) { int v1 = p0; do { v1--; "
        "Integer.bitCount(v1); } while(v1 > 0); return v1; }"
    ),
    "unsignedShifts(IJI)J": (
        "public static long unsignedShifts(int p4, long p5, int p7) { int v4_1 = "
        "(p4 >>> ((p4 >>> p7) >>> 3)); Integer.bitCount(v4_1); return ((p5 >>> p7) "
        ">>> v4_1); }"
    ),
    "unsplit(ZI)I": (
        "public static int unsplit(boolean p2, int p3) { int v0_0 = 200; if (p2) { "
        "v0_0 = 1; } Integer.bitCount(v0_0); return (v0_0 + p3); }"
    ),
    "unsplitByte(Z)V": (
        "public static void unsplitByte(boolean p2) { int v0_0 = 200; if (p2) { "
        "v0_0 = 1; } Byte.valueOf(((byte) v0_0)); return; }"
    ),
    "unsplitLast(Z)V": (
        "public static void unsplitLast(boolean p2) { int v0 = 200; if (p2) { v0 = "
        "1; } Integer.bitCount(v0); return; }"
    ),
    "unsplitSwapped(Z)V": (
        "public static void unsplitSwapped(boolean p2) { int v0 = 1; if (p2) { v0 "
        "= 200; } Integer.bitCount(v0); return; }"
    ),
    "wide(Z)V": (
        "public static void wide(boolean p2) { int v0 = 74565; if (p2) { v0 = 127; "
        "} Integer.bitCount(v0); return; }"
    ),
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DEX))


@pytest.mark.parametrize("name", BODIES)
def test_the_body(name: str, dk) -> None:
    text = dk.decompile_method(f"LReuse;->{name}")
    assert " ".join(text.split()) == BODIES[name]
