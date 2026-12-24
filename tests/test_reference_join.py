"""A variable several values reach has a type that holds them all (dexllm#135).

DAD declares it with the type written last. The type is the nearest superclass
the values share and every use accepts, or the interface a use asks for, from the
hierarchy of the app and of the platform's own classes (dexllm#136).
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

import pytest

import dexllm

ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "native/core_ext/sdk_hierarchy.inc"
DEX = pathlib.Path(__file__).parent / "data" / "reference-join.dex"

# descriptor -> the method's whole text, each run of white space one space
BODIES = {
    "calls(LJoins;)V": ("static void calls(Joins p0) { p0.done(); return; }"),
    "collections(Z)I": (
        "static int collections(boolean p1) { java.util.AbstractCollection v1_5; "
        "if (!p1) { Joins.count = (Joins.count + 1); v1_5 = new "
        "java.util.HashSet(); } else { v1_5 = new java.util.ArrayList(); } "
        'v1_5.add("x"); return v1_5.size(); }'
    ),
    "element(Z[Ljava/lang/String;Ljava/util/List;)I": (
        "static int element(boolean p0, String[] p1, java.util.List p2) { "
        "CharSequence v0_5; if (!p0) { Joins.count = (Joins.count + 1); v0_5 = new "
        'StringBuilder("y"); } else { v0_5 = p1[0]; } return v0_5.length(); }'
    ),
    "named(Z)Ljava/lang/String;": (
        "static String named(boolean p2) { Named v2_7; if (!p2) { Joins.count = "
        "(Joins.count + 1); v2_7 = new Tag(); } else { v2_7 = new Square(); } "
        "return new "
        "StringBuilder().append(v2_7.name()).append(v2_7.hashCode()).toString(); }"
    ),
    "orNull(Z[Ljava/lang/String;)Ljava/lang/String;": (
        "static String orNull(boolean p1, String[] p2) { String v1_1; if (!p1) { "
        "v1_1 = null; } else { v1_1 = p2[1]; } Joins.count = (Joins.count + 1); "
        "return v1_1; }"
    ),
    "rows(I)[[Ljava/lang/String;": (
        "static String[][] rows(int p2) { String[][] v2_1 = new String[p2][]; "
        "String[] v0_1 = new String[2]; v2_1[0] = v0_1; return v2_1; }"
    ),
    "shapes(Z)I": (
        "static int shapes(boolean p1) { Shape v1_5; if (!p1) { Joins.count = "
        "(Joins.count + 1); v1_5 = new Circle(); } else { v1_5 = new Square(); } "
        "return (v1_5.sides() + v1_5.hashCode()); }"
    ),
    "siblings(I)V": (
        "static void siblings(int p2) { Exception v0_0; block0: { int v1_1; try { "
        "Joins.open(p2); v0_0 = null; break block0; } catch (IllegalStateException "
        "v0_0_e) { v0_0 = v0_0_e; v1_1 = (Joins.count + 1); } catch "
        "(java.io.IOException v0_0_e1) { v0_0 = v0_0_e1; v1_1 = (Joins.count - 1); "
        "} Joins.count = v1_1; } if (v0_0 != null) { Joins.any(v0_0); } "
        "Joins.count = (Joins.count + p2); return; }"
    ),
    "sign(ZLjava/lang/StringBuilder;[C)V": (
        "static void sign(boolean p0, StringBuilder p1, char[] p2) { int v0_1; if "
        "(!p0) { v0_1 = 43; } else { v0_1 = 45; } p1.append(((char) v0_1)); p2[0] "
        "= ((char) v0_1); return; }"
    ),
    "subclass(I)V": (
        "static void subclass(int p2) { java.io.IOException v0_0; block0: { int "
        "v1_1; try { Joins.open(p2); v0_0 = null; break block0; } catch "
        "(java.io.FileNotFoundException v0_0_e) { v0_0 = v0_0_e; v1_1 = "
        "(Joins.count + 1); } catch (java.io.IOException v0_0_e1) { v0_0 = "
        "v0_0_e1; v1_1 = (Joins.count - 1); } Joins.count = v1_1; } if (v0_0 != "
        "null) { Joins.io(v0_0); } Joins.count = (Joins.count + p2); return; }"
    ),
    "unrelated(ZLjava/lang/Object;)I": (
        "static int unrelated(boolean p0, Object p1) { if (!p0) { Joins.count = "
        '(Joins.count + 1); p1 = "text"; } if (!(p1 instanceof String)) { return '
        "p1.hashCode(); } else { return ((String) p1).length(); } }"
    ),
    "walk(LShape;I)Ljava/lang/Object;": (
        "static Object walk(Shape p1, int p2) { while(true) { int v0 = (p2 - 1); "
        "if (p2 <= 0) { break; } p1 = new Square(); p2 = v0; } if (p1.sides() <= "
        "0) { return null; } else { return p1; } }"
    ),
    "reused(Ljava/lang/String;Z)I": (
        "static int reused(String p0, boolean p1) { Object v3 = p0; if (p1) { v3 "
        "= Joins.some(); } return v3.hashCode(); }"
    ),
    "asked(I)Z": (
        "static boolean asked(int p1) { Integer v1_1 = Integer.valueOf(p1); "
        "Joins.count = v1_1.hashCode(); return (((Object) v1_1) instanceof "
        "String); }"
    ),
    "lengths(Z)I": (
        "static int lengths(boolean p0) { Shape[] v0_2; if (!p0) { v0_2 = new "
        "Circle[2]; } else { Joins.count = (Joins.count + 1); v0_2 = new "
        "Square[4]; } return v0_2.length; }"
    ),
    "many(I)I": (
        "static int many(int p1) { Shape v1_2; switch (p1) { case 0: v1_2 = new "
        "Many0(); break; case 1: v1_2 = new Many1(); break; case 2: v1_2 = new "
        "Many2(); break; case 3: v1_2 = new Many3(); break; case 4: v1_2 = new "
        "Many4(); break; case 5: v1_2 = new Many5(); break; case 6: v1_2 = new "
        "Many6(); break; case 7: v1_2 = new Many7(); break; case 8: v1_2 = new "
        "Many8(); break; case 9: v1_2 = new Many9(); break; case 10: v1_2 = new "
        "Many10(); break; case 11: v1_2 = new Many11(); break; case 12: v1_2 = "
        "new Many12(); break; case 13: v1_2 = new Many13(); break; case 14: v1_2 "
        "= new Many14(); break; case 15: v1_2 = new Many15(); break; case 16: "
        "v1_2 = new Many16(); break; case 17: v1_2 = new Many17(); break; "
        "default: v1_2 = new Square(); } Joins.count = (Joins.count + 1); return "
        "v1_2.sides(); }"
    ),
    "built(Ljava/lang/String;I)Ljava/lang/Object;": (
        "static Object built(String p0, int p1) { Object v5 = p0; if (p1 > 0) { v5 = "
        "new StringBuilder(p1); } Joins.count = (Joins.count + 1); return v5; }"
    ),
    "grown(Ljava/lang/String;I)Ljava/lang/Object;": (
        "static Object grown(String p1, int p2) { Object v4 = p1; while (v4.hashCode() "
        "< p2) { v4 = new StringBuilder(p2); } return v4; }"
    ),
    "swapped([II)Ljava/lang/Object;": (
        "static Object swapped(int[] p1, int p2) { Object v5 = p1; if (p1[p2] > 0) { "
        "v5 = new String[p2]; } Joins.count = (Joins.count + 1); return v5; }"
    ),
    "stored([Ljava/lang/Object;ILjava/lang/Object;)[Ljava/lang/Object;": (
        "static Object[] stored(Object[] p0, int p1, Object p2) { if (p1 > 0) { p0 = "
        "new String[2]; } Joins.count = (Joins.count + 1); p0[0] = p2; return p0; }"
    ),
    "tested(I)I": (
        "static int tested(int p3) { int v1_3; int[] v0 = Joins.ints(); if "
        "(!(((Object) v0) instanceof String)) { v1_3 = 0; } else { v1_3 = 7; } v0[0] = "
        "p3; return ((v1_3 + v0[1]) + v0.length); }"
    ),
    "texts([Ljava/lang/String;)I": (
        "static int texts(String[] p1) { if (!(((Object) p1) instanceof Integer)) { "
        "return (p1[0].length() + p1.length); } else { return 1; } }"
    ),
    "comparable()I": (
        "static int comparable() { Number[] v0_0 = Joins.numbers(); int v0_1 = "
        "v0_0.length; if ((v0_0 instanceof Comparable[])) { v0_1 += 100; } return "
        "v0_1; }"
    ),
    "unread(I)I": (
        "static int unread(int p1) { return Integer.valueOf(p1).hashCode(); }"
    ),
    "manyArrays([LShape;I)[LShape;": (
        "static Shape[] manyArrays(Shape[] p2, int p3) { switch (p3) { case 0: "
        "Joins.count = (Joins.count + 1); p2 = new Many0[1]; p2[0] = new Many0(); "
        "break; case 1: Joins.count = (Joins.count + 1); p2 = new Many1[1]; p2[0] = "
        "new Many1(); break; case 2: Joins.count = (Joins.count + 1); p2 = new "
        "Many2[1]; p2[0] = new Many2(); break; case 3: Joins.count = (Joins.count + "
        "1); p2 = new Many3[1]; p2[0] = new Many3(); break; case 4: Joins.count = "
        "(Joins.count + 1); p2 = new Many4[1]; p2[0] = new Many4(); break; case 5: "
        "Joins.count = (Joins.count + 1); p2 = new Many5[1]; p2[0] = new Many5(); "
        "break; case 6: Joins.count = (Joins.count + 1); p2 = new Many6[1]; p2[0] = "
        "new Many6(); break; case 7: Joins.count = (Joins.count + 1); p2 = new "
        "Many7[1]; p2[0] = new Many7(); break; case 8: Joins.count = (Joins.count + "
        "1); p2 = new Many8[1]; p2[0] = new Many8(); break; case 9: Joins.count = "
        "(Joins.count + 1); p2 = new Many9[1]; p2[0] = new Many9(); break; case 10: "
        "Joins.count = (Joins.count + 1); p2 = new Many10[1]; p2[0] = new Many10(); "
        "break; case 11: Joins.count = (Joins.count + 1); p2 = new Many11[1]; p2[0] = "
        "new Many11(); break; case 12: Joins.count = (Joins.count + 1); p2 = new "
        "Many12[1]; p2[0] = new Many12(); break; case 13: Joins.count = (Joins.count + "
        "1); p2 = new Many13[1]; p2[0] = new Many13(); break; case 14: Joins.count = "
        "(Joins.count + 1); p2 = new Many14[1]; p2[0] = new Many14(); break; case 15: "
        "Joins.count = (Joins.count + 1); p2 = new Many15[1]; p2[0] = new Many15(); "
        "break; case 16: Joins.count = (Joins.count + 1); p2 = new Many16[1]; p2[0] = "
        "new Many16(); break; case 17: Joins.count = (Joins.count + 1); p2 = new "
        "Many17[1]; p2[0] = new Many17(); break; default: } Joins.count = (Joins.count "
        "+ 1); p2[0].sides(); return p2; }"
    ),
    "<init>()V": ("Joins() { return; }"),
    "any(Ljava/lang/Exception;)V": ("static void any(Exception p0) { return; }"),
    "done()V": ("private void done() { return; }"),
    "ints()[I": ("static int[] ints() { return new int[] {1, 2}; }"),
    "io(Ljava/io/IOException;)V": (
        "static void io(java.io.IOException p0) { return; }"
    ),
    "manyIntoParam(LNamed;ZI)Ljava/lang/String;": (
        "static String manyIntoParam(Named p2, boolean p3, int p4) { Object v4_2; "
        "switch (p4) { case 0: v4_2 = new Tall0(); break; case 1: v4_2 = new Tall1(); "
        "break; case 2: v4_2 = new Tall2(); break; case 3: v4_2 = new Tall3(); break; "
        "case 4: v4_2 = new Tall4(); break; case 5: v4_2 = new Tall5(); break; case "
        "6: v4_2 = new Tall6(); break; case 7: v4_2 = new Tall7(); break; case 8: "
        "v4_2 = new Tall8(); break; case 9: v4_2 = new Tall9(); break; case 10: v4_2 "
        "= new Tall10(); break; case 11: v4_2 = new Tall11(); break; case 12: v4_2 = "
        "new Tall12(); break; case 13: v4_2 = new Tall13(); break; case 14: v4_2 = "
        "new Tall14(); break; case 15: v4_2 = new Tall15(); break; case 16: v4_2 = "
        "new Tall16(); break; case 17: v4_2 = new Tall17(); break; default: v4_2 = "
        "null; } int v0_1 = (Joins.count + v4_2.hashCode()); Joins.count = v0_1; if "
        "(p3) { p2 = ((Named) v4_2); } Joins.count = (v0_1 + 1); return p2.name(); }"
    ),
    "manyNamed(I)Ljava/lang/String;": (
        "static String manyNamed(int p1) { Object v1_2; switch (p1) { case 0: v1_2 = "
        "new Tall0(); break; case 1: v1_2 = new Tall1(); break; case 2: v1_2 = new "
        "Tall2(); break; case 3: v1_2 = new Tall3(); break; case 4: v1_2 = new "
        "Tall4(); break; case 5: v1_2 = new Tall5(); break; case 6: v1_2 = new "
        "Tall6(); break; case 7: v1_2 = new Tall7(); break; case 8: v1_2 = new "
        "Tall8(); break; case 9: v1_2 = new Tall9(); break; case 10: v1_2 = new "
        "Tall10(); break; case 11: v1_2 = new Tall11(); break; case 12: v1_2 = new "
        "Tall12(); break; case 13: v1_2 = new Tall13(); break; case 14: v1_2 = new "
        "Tall14(); break; case 15: v1_2 = new Tall15(); break; case 16: v1_2 = new "
        "Tall16(); break; case 17: v1_2 = new Tall17(); break; default: v1_2 = null; "
        "} Joins.count = (Joins.count + 1); return ((Named) v1_2).name(); }"
    ),
    "manyNamedElement(I)Ljava/lang/String;": (
        "static String manyNamedElement(int p2) { Shape[] v2_1; switch (p2) { case 0: "
        "v2_1 = new Tall0[1]; break; case 1: v2_1 = new Tall1[1]; break; case 2: v2_1 "
        "= new Tall2[1]; break; case 3: v2_1 = new Tall3[1]; break; case 4: v2_1 = "
        "new Tall4[1]; break; case 5: v2_1 = new Tall5[1]; break; case 6: v2_1 = new "
        "Tall6[1]; break; case 7: v2_1 = new Tall7[1]; break; case 8: v2_1 = new "
        "Tall8[1]; break; case 9: v2_1 = new Tall9[1]; break; case 10: v2_1 = new "
        "Tall10[1]; break; case 11: v2_1 = new Tall11[1]; break; case 12: v2_1 = new "
        "Tall12[1]; break; case 13: v2_1 = new Tall13[1]; break; case 14: v2_1 = new "
        "Tall14[1]; break; case 15: v2_1 = new Tall15[1]; break; case 16: v2_1 = new "
        "Tall16[1]; break; case 17: v2_1 = new Tall17[1]; break; default: v2_1 = "
        "null; } Object v2_2 = v2_1[0]; Joins.count = (Joins.count + 1); ((Named) "
        "v2_2).name(); return ((Named) v2_2).name(); }"
    ),
    "manyNamedParam(LNamed;I)Ljava/lang/String;": (
        "static String manyNamedParam(Named p0, int p1) { switch (p1) { case 0: "
        "Joins.count = (Joins.count + 1); p0 = new Tall0(); break; case 1: "
        "Joins.count = (Joins.count + 1); p0 = new Tall1(); break; case 2: "
        "Joins.count = (Joins.count + 1); p0 = new Tall2(); break; case 3: "
        "Joins.count = (Joins.count + 1); p0 = new Tall3(); break; case 4: "
        "Joins.count = (Joins.count + 1); p0 = new Tall4(); break; case 5: "
        "Joins.count = (Joins.count + 1); p0 = new Tall5(); break; case 6: "
        "Joins.count = (Joins.count + 1); p0 = new Tall6(); break; case 7: "
        "Joins.count = (Joins.count + 1); p0 = new Tall7(); break; case 8: "
        "Joins.count = (Joins.count + 1); p0 = new Tall8(); break; case 9: "
        "Joins.count = (Joins.count + 1); p0 = new Tall9(); break; case 10: "
        "Joins.count = (Joins.count + 1); p0 = new Tall10(); break; case 11: "
        "Joins.count = (Joins.count + 1); p0 = new Tall11(); break; case 12: "
        "Joins.count = (Joins.count + 1); p0 = new Tall12(); break; case 13: "
        "Joins.count = (Joins.count + 1); p0 = new Tall13(); break; case 14: "
        "Joins.count = (Joins.count + 1); p0 = new Tall14(); break; case 15: "
        "Joins.count = (Joins.count + 1); p0 = new Tall15(); break; case 16: "
        "Joins.count = (Joins.count + 1); p0 = new Tall16(); break; case 17: "
        "Joins.count = (Joins.count + 1); p0 = new Tall17(); break; default: } "
        "Joins.count = (Joins.count + 1); return p0.name(); }"
    ),
    "manyUses(I)V": (
        "static void manyUses(int p0) { Traits v0_5; if (p0 <= 0) { Joins.count = "
        "(Joins.count + 1); v0_5 = new TraitsB(); } else { v0_5 = new TraitsA(); } "
        "Joins.take0(v0_5); Joins.take1(v0_5); Joins.take2(v0_5); Joins.take3(v0_5); "
        "Joins.take4(v0_5); Joins.take5(v0_5); Joins.take6(v0_5); Joins.take7(v0_5); "
        "Joins.take8(v0_5); Joins.take9(v0_5); Joins.take10(v0_5); "
        "Joins.take11(v0_5); Joins.take12(v0_5); Joins.take13(v0_5); "
        "Joins.take14(v0_5); Joins.take15(v0_5); Joins.take16(((Trait16) v0_5)); "
        "return; }"
    ),
    "numbers()[Ljava/lang/Number;": (
        "static Number[] numbers() { Number[] v1 = new Number[1]; v1[0] = "
        "Integer.valueOf(1); return v1; }"
    ),
    "open(I)V": (
        "static void open(int p1) { if (p1 == 1) { throw new "
        'java.io.FileNotFoundException("1"); } else { if (p1 == 2) { throw new '
        'java.io.IOException("2"); } else { if (p1 == 3) { throw new '
        'IllegalStateException("3"); } else { return; } } } }'
    ),
    "some()Ljava/lang/Object;": ("static Object some() { return Integer.valueOf(5); }"),
}


@pytest.fixture(scope="module")
def dk():
    return dexllm.DexKit(str(DEX))


@pytest.mark.parametrize("name", BODIES)
def test_the_body(name: str, dk) -> None:
    text = dk.decompile_method(f"LJoins;->{name}")
    assert " ".join(text.split()) == BODIES[name]


# --- the compiled-in SDK table ---


def test_the_sdk_table_is_what_the_generator_produces(tmp_path) -> None:
    root = pathlib.Path(
        os.environ.get(
            "DEXLLM_AOSP_DATASET", pathlib.Path.home() / "Project" / "aosp_data_set"
        )
    )
    if not (root / "aosp_classes.csv").is_file():
        pytest.skip(f"no aosp_data_set at {root} (set $DEXLLM_AOSP_DATASET)")
    out = tmp_path / "sdk.inc"
    script = ROOT / "scripts/gen_sdk_hierarchy.py"
    subprocess.run([sys.executable, str(script), str(root), str(out)], check=True)
    assert out.read_text() == TABLE.read_text()


def test_the_sdk_table_is_sorted_for_binary_search() -> None:
    rows = dict(re.findall(r'^\{"([^"]+)", "([^"]+)"\},$', TABLE.read_text(), re.M))
    descs = list(rows)
    assert len(descs) > 9000
    assert descs == sorted(descs, key=lambda s: s.encode())
    # the superclass first, then the interfaces
    assert rows["Ljava/util/ArrayList;"].startswith("Ljava/util/AbstractList;")
    assert "Ljava/util/List;" in rows["Ljava/util/ArrayList;"]
    assert rows["Ljava/util/List;"].startswith("Ljava/lang/Object;")
