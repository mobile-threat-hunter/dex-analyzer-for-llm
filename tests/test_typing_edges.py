"""Types where the bytecode says little (dexllm#101, dexllm#110, dexllm#135).

Hand-written smali: a boolean and a number in one position, a register reused at
another type, a variable that only ever holds null, classes nobody declares.
"""

from __future__ import annotations

import pathlib
import re

import pytest

import dexllm

DATA = pathlib.Path(__file__).parent / "data"

# descriptor -> the method's whole text, each run of white space one space
BODIES = {
    "orderedBools(ZZ)I": (
        "public static int orderedBools(boolean p1, boolean p2) { if ((p1 ? 1 : 0) < "
        "(p2 ? 1 : 0)) { return 2; } else { return 1; } }"
    ),
    "boolIsFive(Z)I": (
        "public static int boolIsFive(boolean p2) { if ((p2 ? 1 : 0) != 5) { return 2; "
        "} else { return 1; } }"
    ),
    "indexBool([IZ)I": (
        "public static int indexBool(int[] p1, boolean p2) { return p1[(p2 ? 1 : 0)]; }"
    ),
    "indexBoolPut([IZ)V": (
        "public static void indexBoolPut(int[] p1, boolean p2) { p1[(p2 ? 1 : 0)] = "
        "(p2 ? 1 : 0); return; }"
    ),
    "otherSideEq(II)I": (
        "public static int otherSideEq(int p4, int p5) { int v0 = 0; if (p4 != 0) { v0 "
        "= 1; } int v2 = (Edges.z() ? 1 : 0); if (p5 != 0) { v2 = v0; } if ((p5 == v0) "
        "|| (v2 == 0)) { return 2; } else { return 1; } }"
    ),
    "byteGetsBig(BI)B": (
        "public static byte byteGetsBig(byte p1, int p2) { int v3 = p1; if (p2 != 0) { "
        "v3 = 300; } Edges.takeI(v3); return ((byte) v3); }"
    ),
    "boolGetsTwo(ZI)I": (
        "public static int boolGetsTwo(boolean p1, int p2) { int v3 = (p1 ? 1 : 0); if "
        "(p2 != 0) { v3 = 2; } return v3; }"
    ),
    "byteOr(BBI)I": (
        "public static int byteOr(byte p1, byte p2, int p3) { if (p3 != 0) { p1 |= p2; "
        "} return p1; }"
    ),
    "byteOrB(BBI)B": (
        "public static byte byteOrB(byte p1, byte p2, int p3) { if (p3 != 0) { p1 |= "
        "p2; } return p1; }"
    ),
    "boolXor(ZZI)Z": (
        "public static boolean boolXor(boolean p1, boolean p2, int p3) { if (p3 != 0) "
        "{ p1 ^= p2; } return p1; }"
    ),
    "noGroundWide(I)J": (
        "public static long noGroundWide(int p4) { long v0; do { } while(p4 <= 0); "
        "return v0; }"
    ),
    "ownType3(II)J": (
        "public static long ownType3(int p6, int p7) { long v2 = Edges.j(); if (p6 == "
        "0) { Edges.takeD(Edges.d()); } else { long v0_1 = Edges.j(); if (p7 != 0) { "
        "v2 = v0_1; } } return v2; }"
    ),
    "nestedInts2([[[[II)Z": (
        "public static boolean nestedInts2(int[][][][] p8, int p9) { int[][][] v5_0 = "
        "p8[p9]; Edges.takeO(v5_0); int[][] v3_0 = v5_0[p9]; Edges.takeO(v3_0); int[] "
        "v2_1 = v3_0[p9]; Edges.takeO(v2_1); int v1_1 = v2_1[p9]; float[][][] v5_1 = "
        "new float[p9][][]; Edges.takeO(v5_1); float[][] v3_1 = new float[p9][]; "
        "Edges.takeO(v3_1); float[] v2_0 = new float[p9]; Edges.takeO(v2_0); if (v1_1 "
        "== 0) { Edges.takeF(Edges.f()); return false; } else { return true; } }"
    ),
    "nullField(I)I": (
        "public static int nullField(int p7) { Edges v0 = null; if (p7 != 0) { "
        "Edges.i(); v0 = null; } return v0.inst; }"
    ),
    "nullIntoTyped(IILjava/lang/String;)Ljava/lang/String;": (
        "public static String nullIntoTyped(int p5, int p6, String p7) { String v0 = "
        "null; if (p5 != 0) { Edges.i(); v0 = null; } String v1 = Edges.s(p7); if (p6 "
        "!= 0) { v1 = v0; } v1.hashCode(); v0.hashCode(); return v1; }"
    ),
    "nullIntoTypedB(IILjava/lang/String;)I": (
        "public static int nullIntoTypedB(int p5, int p6, String p7) { String v0 = "
        "null; if (p5 != 0) { Edges.i(); v0 = null; } String v1 = Edges.s(p7); if (p6 "
        "!= 0) { v1 = v0; } int v3 = v0.hashCode(); return (v1.hashCode() + v3); }"
    ),
    "nullThrown(II)I": (
        "public static int nullThrown(int p6, int p7) { if (p7 == 0) { return "
        "(Edges.i() + p7); } else { Throwable v0_2 = null; if (p6 != 0) { Edges.i(); "
        "v0_2 = null; } throw v0_2; } }"
    ),
    "cloneable(I)Ljava/lang/Cloneable;": (
        "public static Cloneable cloneable(int p3) { Cloneable v0; if (p3 == 0) { v0 = "
        "new String[3]; } else { v0 = new int[3]; } Edges.i(); return v0; }"
    ),
    "cloneableParam(Ljava/lang/Cloneable;I)Ljava/lang/Cloneable;": (
        "public static Cloneable cloneableParam(Cloneable p2, int p3) { if (p3 != 0) { "
        "p2 = new String[3]; } Edges.i(); return p2; }"
    ),
    "arraysLen(I)I": (
        "public static int arraysLen(int p3) { Object[] v0; if (p3 == 0) { v0 = new "
        "String[3][]; } else { v0 = new int[3][]; } return v0.length; }"
    ),
    "unknownJoin(I)V": (
        "public static void unknownJoin(int p3) { Unk2 v0; if (p3 == 0) { v0 = "
        "Unk2.get(); } else { v0 = Unk1.get(); } Unk2.take(v0); Unk2.take(v0); return; "
        "}"
    ),
    "unknownParam(LUnk2;I)V": (
        "public static void unknownParam(Unk2 p2, int p3) { if (p3 != 0) { p2 = "
        "Unk1.get(); } Unk2.take(p2); Unk2.take(p2); return; }"
    ),
    "caughtUnknown(I)V": (
        "public static void caughtUnknown(int p3) { Throwable v0_1; try { if "
        "(Edges.i() != 0) { return; } else { v0_1 = new IllegalStateException(); } } "
        "catch (UnkEx v0_1_e) { v0_1 = v0_1_e; } Edges.takeT(v0_1); throw v0_1; }"
    ),
    "joinedField(ILEdges;Ljava/lang/String;)I": (
        "public static int joinedField(int p5, Edges p6, String p7) { Unk2 v0; if (p5 "
        "== 0) { v0 = Unk2.get(); } else { v0 = Unk1.get(); } return v0.inst; }"
    ),
    "joinedThrow(I)I": (
        "public static int joinedThrow(int p7) { Unk2 v0; if (p7 == 0) { v0 = "
        "Unk2.get(); } else { v0 = Unk1.get(); } throw v0; }"
    ),
    "compound(ZZ)Z": (
        "public static boolean compound(boolean p2, boolean p3) { if (!p3) { int v0; "
        "if (p3 == p2) { v0 = 1; } else { v0 = 0; } p2 = (((p2 ? 1 : 0) & v0) != 0); "
        "Edges.z(); } return p2; }"
    ),
    "arrayThenObject([II)Ljava/lang/Object;": (
        "public static Object arrayThenObject(int[] p3, int p4) { Object v7 = p3; int "
        "v0_1 = (p3.length + p3[p4]); p3[p4] = v0_1; if (v0_1 != 0) { v7 = Edges.o(); "
        "} return v7; }"
    ),
    "<init>(I)V": (
        "public Edges(int p3) { this(p3, 1); Object v2_1 = Edges.o(); "
        "Edges.takeO(v2_1); Edges.takeO(v2_1); return; }"
    ),
    "arrayOrBuilder(Z)Ljava/lang/Object;": (
        "public static Object arrayOrBuilder(boolean p4) { Object v0_1; if (!p4) { "
        "v0_1 = new StringBuilder(); } else { v0_1 = new String[2]; ((String[]) "
        'v0_1)[0] = "a"; Edges.takeO(((String[]) v0_1)[0]); } return v0_1; }'
    ),
    "arraysThenBuilder(ZZ)Ljava/lang/Object;": (
        "public static Object arraysThenBuilder(boolean p4, boolean p5) { Object "
        "v0_1; if (!p4) { v0_1 = new StringBuilder(); } else { if (!p5) { v0_1 = new "
        "Integer[2]; } else { v0_1 = new String[2]; } Edges.takeO(((Object[]) "
        "v0_1)[0]); } return v0_1; }"
    ),
    "byteThenLong(I)J": (
        "public static long byteThenLong(int p4) { byte v0 = Edges.bytes[p4]; if ((v0 "
        "& 192) != 0) { return (((long) v0) & 3L); } else { return 0L; } }"
    ),
    "castAcross(Ljava/lang/String;)I": (
        "public static int castAcross(String p1) { return ((Integer) ((Object) "
        "p1)).intValue(); }"
    ),
    "castThenCall(Ljava/lang/String;)V": (
        "public static void castThenCall(String p2) { Edges.i(); "
        "Edges.takeO(((Object) p2)); return; }"
    ),
    "copiedFlagA(I)Z": (
        "public static boolean copiedFlagA(int p3) { boolean v2_0; if (p3 == 0) { "
        "v2_0 = true; } else { v2_0 = false; } Edges.takeI((v2_0 ? 1 : 0)); return "
        "Edges.z(); }"
    ),
    "copiedFlagB(I)Z": (
        "public static boolean copiedFlagB(int p3) { boolean v2_0; if (p3 == 0) { "
        "v2_0 = true; } else { v2_0 = false; } if ((v2_0 ^ true)) { "
        "Edges.takeZ(v2_0); } return Edges.z(); }"
    ),
    "copiedNumber(I)V": (
        "public static void copiedNumber(int p3) { int v2_1; if (!Edges.z()) { v2_1 = "
        "4; } else { v2_1 = 0; } Edges.takeI(v2_1); if (Edges.z()) { Edges.takeI(4); "
        "} return; }"
    ),
    "copiedTwo(Z)Z": (
        "public static boolean copiedTwo(boolean p3) { int v2; boolean v1 = false; if "
        "(!p3) { v2 = 0; } else { v2 = 2; } if (v2 != 0) { Edges.takeI(2); v1 = "
        "Edges.flag(); } return v1; }"
    ),
    "copyOfWider(IZ)V": (
        "public static void copyOfWider(int p2, boolean p3) { Number v0 = "
        "Integer.valueOf(p2); Number v1 = v0; if (p3) { v0 = Edges.number(); } "
        "Edges.takesNumber(v0); Edges.takesNumber(v1); Edges.takesNumber(v1); return; "
        "}"
    ),
    "copyTakes(ZZLjava/lang/CharSequence;)Ljava/lang/CharSequence;": (
        "public static CharSequence copyTakes(boolean p3, boolean p4, CharSequence "
        'p5) { CharSequence v0_0; if (!p3) { v0_0 = "a"; } else { v0_0 = new '
        "StringBuilder(); } Edges.takeO(v0_0); CharSequence v1 = p5; if (p4) { v1 = "
        "v0_0; } return v1; }"
    ),
    "copyThenString(I)I": (
        "public static int copyThenString(int p2) { int v0 = Edges.num; if (v0 == 0) "
        "{ int v1_0 = Edges.i(); Edges.takeI(v1_0); v0 = v1_0; if (p2 == 0) { "
        'Edges.takeO("x"); v0 = 4; } } return v0; }'
    ),
    "deepElements([[[[[[[[[[[[FI)V": (
        "public static void deepElements(float[][][][][][][][][][][][] p18, int p19) "
        "{ float v13_0 = 0f; float[] v1_0 = null; float[][] v2_0 = null; float[][][] "
        "v3_0 = null; float[][][][] v4_0 = null; float[][][][][] v5_0 = null; "
        "float[][][][][][] v6_0 = null; float[][][][][][][] v7_0 = null; "
        "float[][][][][][][][] v8_0 = null; float[][][][][][][][][] v9_0 = null; "
        "float[][][][][][][][][][] v10_0 = null; float[][][][][][][][][][][] v11_0 = "
        "null; do { if (v1_0 != null) { v13_0 = v1_0[0]; } if (v2_0 != null) { v1_0 = "
        "v2_0[0]; } if (v3_0 != null) { v2_0 = v3_0[0]; } if (v4_0 != null) { v3_0 = "
        "v4_0[0]; } if (v5_0 != null) { v4_0 = v5_0[0]; } if (v6_0 != null) { v5_0 = "
        "v6_0[0]; } if (v7_0 != null) { v6_0 = v7_0[0]; } if (v8_0 != null) { v7_0 = "
        "v8_0[0]; } if (v9_0 != null) { v8_0 = v9_0[0]; } if (v10_0 != null) { v9_0 = "
        "v10_0[0]; } if (v11_0 != null) { v10_0 = v11_0[0]; } if (p18 != null) { "
        "v11_0 = p18[0]; } p19--; } while(p19 != 0); Edges.takeF((v13_0 + v13_0)); "
        "Edges.takeF(v13_0); Edges.takeI(1); Edges.takeI(1); Edges.takeI(2); "
        "Edges.takeI(2); Edges.takeI(3); Edges.takeI(3); Edges.takeI(4); "
        "Edges.takeI(4); Edges.takeI(5); Edges.takeI(5); Edges.takeI(6); "
        "Edges.takeI(6); Edges.takeI(7); Edges.takeI(7); Edges.takeI(8); "
        "Edges.takeI(8); Edges.takeI(9); Edges.takeI(9); Edges.takeI(10); "
        "Edges.takeI(10); Edges.takeI(11); Edges.takeI(11); Edges.takeI(12); "
        "Edges.takeI(12); Edges.takeI(13); Edges.takeI(13); return; }"
    ),
    "flagThenByte([BI)B": (
        "public static byte flagThenByte(byte[] p3, int p4) { int v0_0; if (p4 != 0) "
        "{ v0_0 = 0; } else { v0_0 = 1; } if (v0_0 != 0) { Edges.takeI(v0_0); } "
        "return p3[0]; }"
    ),
    "intOfFloats(Z)V": (
        "public static void intOfFloats(boolean p4) { Object v1 = Edges.ints(); int "
        "v0_1 = ((int[]) v1)[1]; if (p4) { v1 = Edges.floats(); } int v2 = (v0_1 / "
        "2); Edges.takeO(v1); Edges.takeI(v2); Edges.takeI(v0_1); return; }"
    ),
    "intThenFloats([IZ)I": (
        "public static int intThenFloats(int[] p3, boolean p4) { Object v7 = p3; int "
        "v0_1 = p3[1]; if (p4) { v7 = Edges.floats(); } Edges.takeO(v7); "
        "String.valueOf(v0_1); return v0_1; }"
    ),
    "keptA(I)Ljava/lang/Iterable;": (
        "public Iterable keptA(int p6) { Iterable v2_0; int v0_1 = (this.count + p6); "
        "if (v0_1 >= 0) { v2_0 = new java.util.LinkedHashSet(this.list, this.count, "
        "v0_1); } else { v2_0 = new java.util.ArrayList(((Iterable) this), p6); } "
        "return ((Iterable) ((java.util.Collection) v2_0)); }"
    ),
    "keptB(I)Ljava/util/Collection;": (
        "public java.util.Collection keptB(int p6) { java.util.Collection v2_0; int "
        "v0_1 = (this.count + p6); if (v0_1 >= 0) { v2_0 = new "
        "java.util.LinkedList(this.list, this.count, v0_1); } else { v2_0 = new "
        "java.util.ArrayList(((java.util.Collection) this), p6); } return "
        "((java.util.Collection) ((java.util.List) v2_0)); }"
    ),
    "longOfDoubles(Z)V": (
        "public static void longOfDoubles(boolean p6) { Object v2 = Edges.longs(); "
        "long v0_1 = ((long[]) v2)[1]; if (p6) { v2 = Edges.doubles(); } "
        "Edges.takeO(v2); Edges.takeJ(v0_1); Edges.takeJ(v0_1); return; }"
    ),
    "narrowerParam(Ljava/lang/CharSequence;Z)V": (
        "public static void narrowerParam(CharSequence p2, boolean p3) { Object v5 = "
        "p2; if (p3) { v5 = new StringBuilder(); ((StringBuilder) v5).append(1); } "
        "((CharSequence) v5).length(); return; }"
    ),
    "nullCopied(ZLjava/lang/Object;)Ljava/lang/Object;": (
        "public static Object nullCopied(boolean p3, Object p4) { Object v0 = null; "
        "if (p3) { v0 = null; } Object v1 = p4; if (p4 == null) { v1 = v0; } "
        "Edges.i(); return v1; }"
    ),
    "nullObjectD(ZLEdges;)I": (
        "public static int nullObjectD(boolean p2, Edges p3) { Object v0_0; if (!p2) "
        "{ v0_0 = null; } else { Edges.i(); v0_0 = null; } return v0_0.hashCode(); }"
    ),
    "nullObjectE(Z[Ljava/lang/Object;)V": (
        "public static void nullObjectE(boolean p2, Object[] p3) { Object v0; if "
        "(!p2) { v0 = null; } else { Edges.i(); v0 = null; } p3[1] = v0; return; }"
    ),
    "shortToByte([S[C[BS)V": (
        "public static void shortToByte(short[] p3, char[] p4, byte[] p5, short p6) { "
        "p5[0] = ((byte) p3[0]); p3[0] = ((short) p4[0]); p4[0] = ((char) p5[0]); "
        "p3[0] = p5[0]; p4[0] = ((char) p6); return; }"
    ),
    "storedInArray(Z[Ljava/lang/CharSequence;I)V": (
        "public static void storedInArray(boolean p1, CharSequence[] p2, int p3) { "
        'CharSequence v0_0; if (!p1) { v0_0 = "a"; } else { v0_0 = new '
        "StringBuilder(); } p2[p3] = v0_0; return; }"
    ),
    "storedInField(ZLEdges;)V": (
        "public static void storedInField(boolean p1, Edges p2) { CharSequence v0_0; "
        'if (!p1) { v0_0 = "a"; } else { v0_0 = new StringBuilder(); } p2.text = '
        "v0_0; return; }"
    ),
    "storedInFilled(Z)[Ljava/lang/CharSequence;": (
        "public static CharSequence[] storedInFilled(boolean p1) { CharSequence v0_0; "
        'if (!p1) { v0_0 = "a"; } else { v0_0 = new StringBuilder(); } return new '
        "CharSequence[] {v0_0}; }"
    ),
    "storedInStatic(Z)V": (
        "public static void storedInStatic(boolean p1) { CharSequence v0_0; if (!p1) "
        '{ v0_0 = "a"; } else { v0_0 = new StringBuilder(); } Edges.last = v0_0; '
        "return; }"
    ),
    "thisInALoop(I)Ljava/lang/Object;": (
        "public Object thisInALoop(int p2) { Object v3 = this; while(true) { "
        'Edges.takeO(v3); if (p2 <= 0) { break; } v3 = "x"; p2--; } return v3; }'
    ),
    "thisOrText(Z)Ljava/lang/CharSequence;": (
        "public CharSequence thisOrText(boolean p2) { CharSequence v1_1; if (!p2) { "
        'v1_1 = ((CharSequence) this); } else { v1_1 = "x"; } return v1_1; }'
    ),
    "thisThenObject([LEdges;)LEdges;": (
        "public Edges thisThenObject(Edges[] p3) { p3[0] = this; "
        "Edges.takeI(this.inst); Object v2_1 = Edges.o(); Edges.takeO(v2_1); "
        "Edges.takeO(v2_1); return this; }"
    ),
    "useTakesOne(ZLjava/lang/CharSequence;)Ljava/lang/CharSequence;": (
        "public static CharSequence useTakesOne(boolean p2, CharSequence p3) { Object "
        "v0_0; if (!p2) { v0_0 = p3; } else { v0_0 = new StringBuilder(p3); "
        "((StringBuilder) v0_0).setLength(1); } return ((CharSequence) v0_0); }"
    ),
    "<init>(BI)V": (
        "public Edges(byte p2, int p3) { this(p3); int v4 = p2; if (p3 != 0) { v4 = "
        "(p2 + 1); } Edges.i(v4); return; }"
    ),
    "<init>(BI[I)V": (
        "public Edges(byte p2, int p3, int[] p4) { this(p2); int v5 = p2; while (p3 "
        "!= 0) { v5++; Edges.i(v5); p3--; } return; }"
    ),
    "<init>(CII)V": (
        "public Edges(char p2, int p3, int p4) { int v5 = p2; if (p3 != 0) { v5 = (p2 "
        "+ 1); } this(v5); return; }"
    ),
    "boolThenInt(IZZ)V": (
        "public static void boolThenInt(int p1, boolean p2, boolean p3) { int v4 = "
        "(p2 ? 1 : 0); if (p3) { v4 = p1; } int v0 = v4; if (p1 < 0) { v0 = "
        "(Edges.flag ? 1 : 0); } Edges.takeI(v0); return; }"
    ),
    "copyOfCopyOfWider(IZ)V": (
        "public static void copyOfCopyOfWider(int p3, boolean p4) { Number v2 = "
        "Integer.valueOf(p3); Number v1 = v2; if (p4) { v2 = Edges.number(); } "
        "Edges.takeN(v2); Number v0 = v1; if (p4) { Edges.takeN(v1); v1 = "
        "Integer.valueOf(); } Edges.takeN(v1); Edges.takeN(v0); Edges.takeN(v0); "
        "return; }"
    ),
    "copyOfWide(ICZ)I": (
        "public static int copyOfWide(int p1, char p2, boolean p3) { int v4 = p2; if "
        "(p3) { v4 = (p1 ^ p2); } int v0 = v4; if (p1 < 0) { v0 = ((byte) p1); } "
        "return v0; }"
    ),
    "manyArrays(Z)V": (
        "public static void manyArrays(boolean p2) { Object v0_1; if (!p2) { v0_1 = "
        "new Integer[1][][][][][][]; } else { v0_1 = new String[1][][][][][][]; } "
        "Edges.take(((Object[]) v0_1)); Edges.take(((Object[][]) v0_1)); "
        "Edges.take(((Object[][][]) v0_1)); Edges.take(((Object[][][][]) v0_1)); "
        "Edges.take(((Object[][][][][]) v0_1)); Edges.take(((Object[][][][][][]) "
        "v0_1)); Edges.take(((java.io.Serializable[]) v0_1)); "
        "Edges.take(((java.io.Serializable[][]) v0_1)); "
        "Edges.take(((java.io.Serializable[][][]) v0_1)); "
        "Edges.take(((java.io.Serializable[][][][]) v0_1)); "
        "Edges.take(((java.io.Serializable[][][][][]) v0_1)); "
        "Edges.take(((java.io.Serializable[][][][][][]) v0_1)); "
        "Edges.take(((Cloneable[]) v0_1)); Edges.take(((Cloneable[][]) v0_1)); "
        "Edges.take(((Cloneable[][][]) v0_1)); Edges.take(((Cloneable[][][][]) "
        "v0_1)); Edges.take(((Cloneable[][][][][]) v0_1)); "
        "Edges.take(((java.io.Serializable[][][][][][][]) v0_1)); return; }"
    ),
    "narrowerReturned(Ljava/lang/CharSequence;ZZ)Ljava/lang/StringBuilder;": (
        "public static StringBuilder narrowerReturned(CharSequence p1, boolean p2, "
        "boolean p3) { Object v6 = p1; if (p2) { v6 = new StringBuilder(); if (p3) { "
        "return ((StringBuilder) v6); } } ((CharSequence) v6).length(); return null; "
        "}"
    ),
    "orThenShort(CZ)I": (
        "public static int orThenShort(char p1, boolean p2) { int v0 = (p1 | 1); if "
        "(p2) { v0 = ((short) v0); } return v0; }"
    ),
    "thisOrNew(I)Ljava/lang/Object;": (
        "public Object thisOrNew(int p3) { switch (p3) { case 1: this = new Edges; "
        "this(); break; case 2: this = 0; break; default: this.inst = (this.inst + "
        "p3); } return this; }"
    ),
    "<init>(SI)V": (
        "public Edges(short p3, int p4) { int v5 = p3; try { this(p4); v5 = (p3 + 1); "
        "Edges.takeI(v5); return; } catch (RuntimeException v0) { Edges.takeI(v5); "
        "throw v0; } }"
    ),
    "<init>(SIZ)V": (
        "public Edges(short p2, int p3, boolean p4) { int v5 = p2; if (!p4) { "
        "this(p3); v5 = (p2 + 1); if (v5 <= 0) { return; } } Edges.takeI(v5); throw "
        "null; }"
    ),
    "<init>(SZ)V": (
        "public Edges(short p2, boolean p3) { int v4 = p2; if (!p3) { this((p3 ? 1 : "
        "0)); } else { this(p2); v4 = (p2 + 1); } Edges.takeI(v4); return; }"
    ),
    "floatThenFlag(F)I": (
        "public static int floatThenFlag(float p2) { int v0 = (Edges.gz() ? 1 : 0); "
        "Edges.uz((v0 != 0)); return v0; }"
    ),
    "<init>(BIIZ)V": (
        "public Edges(byte p5, int p6, int p7, boolean p8) { Edges.takeO(new "
        "StringBuilder()); if (p8) { Edges.takeI(p6); } this(p6); int v11 = p5; if "
        "(p7 != 0) { v11 = (p5 + 1); } Edges.takeI(v11); return; }"
    ),
    "ownTypeInt(II)I": (
        "public static int ownTypeInt(int p3, int p4) { int v1 = Edges.i(); if (p3 == "
        "0) { Edges.takeF(Edges.f()); } else { int v0_1 = Edges.i(); if (p4 != 0) { "
        "v1 = v0_1; } } return v1; }"
    ),
    "copyOfArray([Ljava/lang/Integer;[Ljava/lang/Number;ZZI)V": (
        "public static void copyOfArray(Integer[] p4, Number[] p5, boolean p6, "
        "boolean p7, int p8) { Number[] v0 = p4; Integer[] v1 = ((Integer[]) p4); if "
        "(p6) { v0 = p5; } Edges.na(v0); if (p7) { v1 = Edges.gina(); } "
        "Edges.in(v1[p8]); return; }"
    ),
    "copyOfWiderArray(Z)I": (
        "public static int copyOfWiderArray(boolean p4) { Number[] v0 = Edges.gia(); "
        "Integer[] v1 = ((Integer[]) v0); if (p4) { v0 = Edges.gna(); } Edges.na(v0); "
        "return v1[0].intValue(); }"
    ),
    "copyOfWiderParam([Ljava/lang/Number;[Ljava/lang/Integer;ZI)V": (
        "public static void copyOfWiderParam(Number[] p3, Integer[] p4, boolean p5, "
        "int p6) { if (p5) { p3 = p4; Integer[] v1 = ((Integer[]) p4); if (p6 == 0) { "
        "v1 = Edges.gina(); } Edges.in(v1[p6]); } Edges.na(p3); return; }"
    ),
    "copyOfWiderRows(Z)I": (
        "public static int copyOfWiderRows(boolean p4) { Object[] v0 = Edges.gii(); "
        "int[][] v1_0 = ((int[][]) v0); if (p4) { v0 = Edges.go(); } Edges.to(v0); "
        "return v1_0[0][0]; }"
    ),
    "copyOfWiderThrown(Z)V": (
        "public static void copyOfWiderThrown(boolean p3) { try { Throwable v0_0 = "
        "Edges.gre(); RuntimeException v1 = ((RuntimeException) v0_0); if (p3) { v0_0 "
        "= Edges.gt(); } Edges.t(v0_0); throw v1; } catch (Throwable v0) { return; } "
        "}"
    ),
    "copyThrown(Ljava/lang/RuntimeException;Ljava/lang/RuntimeException;Ljava/lang/Throwable;ZZ)V": (
        "public static void copyThrown(RuntimeException p3, RuntimeException p4, "
        "Throwable p5, boolean p6, boolean p7) { Throwable v0 = p3; RuntimeException "
        "v1 = ((RuntimeException) p3); if (p6) { v0 = p5; } Edges.t(v0); if (p7) { v1 "
        "= p4; } throw v1; }"
    ),
    "io()V": ("static void io() { return; }"),
    "rethrownCopy(Z)V": (
        "public static void rethrownCopy(boolean p3) { java.io.IOException v0_1; if "
        "(!p3) { v0_1 = new java.io.EOFException(); } else { try { Edges.io(); "
        "return; } catch (java.io.FileNotFoundException v0_1_e) { v0_1 = v0_1_e; if "
        "(p3) { throw ((java.io.FileNotFoundException) v0_1); } } } throw v0_1; }"
    ),
    "copyOfWiderToParam(Ljava/lang/Integer;ZI)V": (
        "public static void copyOfWiderToParam(Integer p4, boolean p5, int p6) { if "
        "(p5) { Object v0 = Integer.valueOf(p6); Integer v1 = ((Integer) v0); if (p6 "
        "== 0) { v0 = Edges.number(); } Edges.takesNumber(((Number) v0)); "
        "Edges.takesNumber(((Number) v0)); Edges.takesNumber(v1); p4 = v1; "
        "Edges.takesNumber(v1); } Edges.takesNumber(p4); return; }"
    ),
    "nullToParam(Ljava/lang/String;Ljava/lang/Integer;I)V": (
        "public static void nullToParam(String p2, Integer p3, int p4) { if ((p4 & 1) "
        "!= 0) { p2 = null; } if ((p4 & 2) != 0) { p3 = null; } Edges.s(p2); "
        "Edges.in(p3); return; }"
    ),
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DATA / "typing-edges.dex"))


@pytest.mark.parametrize("name", BODIES)
def test_the_body(name: str, dk) -> None:
    text = dk.decompile_method(f"LEdges;->{name}")
    assert " ".join(text.split()) == BODIES[name]


def _from_ast(node, found: list[str]) -> None:
    """Every comparison, `(z ? 1 : 0)` and cast below `node`."""
    if not isinstance(node, (list, tuple)):
        return
    if node and node[0] == "BinaryInfix" and node[2] in COMPARE:
        found.append(node[2])
    elif node and node[0] == "Cast":
        found.append("cast")
    elif node and node[0] == "Conditional":
        if [value[1] for value in node[1][1:]] == ["1", "0"]:
            found.append("int")
    for child in node:
        _from_ast(child, found)


COMPARE = {"<", "<=", ">", ">=", "==", "!="}
IN_TEXT = re.compile(r" (<=?|>=?|==|!=) |( \? 1 : 0\))|(\(\([\w.$]+(?:\[\])*\) )")


@pytest.mark.parametrize(
    "dex", ["typing-edges", "bool-int", "cmp-value", "register-reuse", "reference-join"]
)
def test_the_ast_has_the_same_conversions(dex: str) -> None:
    dk = dexllm.DexKit(str(DATA / f"{dex}.dex"))
    checked = 0
    for method in dk.list_methods():
        text = dk.decompile_method(method)
        if not text:
            continue
        want = [
            compare or ("int" if one else "cast")
            for compare, one, _ in IN_TEXT.findall(text)
        ]
        found: list[str] = []
        _from_ast(dk.decompile_method_ast(method)["ast"]["body"], found)
        assert sorted(found) == sorted(want), text
        checked += len(want)
    assert checked


def test_classes_that_extend_one_another() -> None:
    """The copies of `swap` used to raise each other's type for ever."""
    dk = dexllm.DexKit(str(DATA / "class-cycle.dex"))
    text = dk.decompile_method("LCycleA;->swap(I)V")
    assert " ".join(text.split()) == (
        "public static void swap(int p3) { CycleB v0 = CycleA.a; CycleA v1 = CycleA.b; "
        "do { CycleA.use(v0, v1, v1); CycleA v2 = v0; v0 = v1; v1 = v2; p3--; } "
        "while(p3 > 0); return; }"
    )


# What `missing.Base` and `missing.Other` extend is unknown. A `Base` is no `Orphan`
# all the same, since an `Orphan` is a `Base`; an `Other` may be one, and is not cast.
ORPHANS = {
    "copied(LOrphan;ZI)V": (
        "public static void copied(Orphan p3, boolean p4, int p5) { if (p4) { "
        "Object v0 = Orphan.orphan(); p3 = ((Orphan) v0); if (p5 == 0) { v0 = "
        "Orphan.base(); } Orphan.use(((missing.Base) v0)); "
        "Orphan.use(((missing.Base) v0)); } Orphan.use(p3); return; }"
    ),
    "superToParam(LOrphan;ZLmissing/Base;)V": (
        "public static void superToParam(Orphan p1, boolean p2, missing.Base p3) { "
        "missing.Base v4 = p1; if (p2) { v4 = p3; } Orphan.use(v4); return; }"
    ),
    "callToParam(LOrphan;Z)V": (
        "public static void callToParam(Orphan p1, boolean p2) { missing.Base v3 = "
        "p1; if (p2) { v3 = Orphan.base(); } Orphan.use(v3); return; }"
    ),
    "mayBeOrphan(ZZ)V": (
        "public static void mayBeOrphan(boolean p3, boolean p4) { missing.Base v0 = "
        "Orphan.other(); Orphan v1 = v0; if (p3) { v0 = Orphan.base(); } "
        "Orphan.use(v0); Orphan.use(v0); if (p4) { v1 = Orphan.orphan(); } throw "
        "v1; }"
    ),
}


@pytest.mark.parametrize("method", ORPHANS)
def test_a_class_of_unknown_ancestry(method: str) -> None:
    dk = dexllm.DexKit(str(DATA / "class-orphan.dex"))
    text = dk.decompile_method("LOrphan;->" + method)
    assert " ".join(text.split()) == ORPHANS[method]
