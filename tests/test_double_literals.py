"""dexllm#118 -- a whole `double` is written with its decimal point.

It was written `1`, an int, on the ground that Java widens it. It does not where the
int is another value: `-0` is 0, `1 / 2` is 0, `10000000000` is no int, and a bare `1`
picks an `(I)` or `(Object)` overload. The AST already had the point. In a float or
double sum a constant is raw bits, and the bits 1 were taken for the number: `v++`.
"""

from __future__ import annotations

import json
import locale
import re
import subprocess
import sys

import pytest
from conftest import REPO_ROOT

dexllm = pytest.importorskip("dexllm")

FIXTURE = REPO_ROOT / "tests" / "data" / "double-literals.dex"

BODIES = {
    "negZero()D": "return -0.0;",
    "negOfZero()D": "return (- 0.0);",
    "ratio()D": "return (1.0 / 2.0);",
    "big()D": "return 10000000000.0;",
    "exponent()D": "return 1e+17;",
    "huge()D": "return 1.0000000000000001e+300;",
    "overload()V": "String.valueOf(1.0);",
    "array()[D": "v0_1 = {2.0, -0.0};",
    "smallestStep(DI)D": "p3 += 4.9406564584124654e-324;",
}

STATICS = {
    "BIG": "10000000000.0",
    "EXPONENT": "1e+17",
    "HALF": "0.5",
    "HUGE": "1.0000000000000001e+300",
    "MINUS_ZERO": "-0.0",
    "WHOLE": "3.0",
}


@pytest.fixture(scope="module")
def dk():
    assert dexllm.verify(str(FIXTURE))[0]["valid"]
    return dexllm.DexKit(str(FIXTURE))


@pytest.mark.parametrize("method", BODIES)
def test_a_body(dk, method: str) -> None:
    lines = dk.decompile_method("LDoubles;->" + method).split("\n")
    assert BODIES[method] in [line.strip() for line in lines]


@pytest.mark.parametrize(
    "method, line, step",
    [
        ("smallestStep(DI)D", "p3 += 4.9406564584124654e-324;", False),
        ("smallestStepBack(FI)F", "p2 -= 1.40129846e-45f;", False),
        ("intStep(I)I", "p1++;", True),
        ("longStep(J)J", "p4--;", True),
        ("twoSteps(I)I", "p1 += 2;", False),
        ("orOne(I)I", "p1 |= 1;", False),
    ],
)
def test_the_bits_1_are_not_a_step_of_one(dk, method, line, step) -> None:
    descriptor = "LDoubles;->" + method
    assert line in [x.strip() for x in dk.decompile_method(descriptor).split("\n")]
    tree = json.dumps(dk.decompile_method_ast(descriptor)["ast"])
    variable = line.split()[0].rstrip("+-;")
    unary = [
        f'["Unary", [["Local", "{variable}"]], "{op}", true]' for op in ("++", "--")
    ]
    assert any(u in tree for u in unary) is step


def test_the_static_initializers(dk) -> None:
    text = dk.decompile_class("LDoubles;")
    assert dict(re.findall(r"double (\w+) = (\S+);", text)) == STATICS


@pytest.mark.parametrize("method", BODIES)
def test_the_ast_has_the_same_values(dk, method: str) -> None:
    tree = dk.decompile_method_ast("LDoubles;->" + method)["ast"]
    in_ast = re.findall(r'"Literal", "([^"]+)", \[".double"', json.dumps(tree))
    in_text = re.findall(r"(-?\d+(?:\.\d+(?:e[+-]\d+)?|e[+-]\d+))", BODIES[method])
    assert [float(x).hex() for x in in_ast] == [float(x).hex() for x in in_text]


def _comma_locale() -> str | None:
    """A locale of this machine that writes 0.5 as `0,5`."""
    saved = locale.setlocale(locale.LC_NUMERIC)
    try:
        for name in ("de_DE.UTF-8", "fr_FR.UTF-8", "en_DK.UTF-8", "de_DE", "fr_FR"):
            try:
                locale.setlocale(locale.LC_NUMERIC, name)
            except locale.Error:
                continue
            if locale.localeconv()["decimal_point"] == ",":
                return name
        return None
    finally:
        locale.setlocale(locale.LC_NUMERIC, saved)


def test_a_decimal_comma_locale_changes_nothing(dk) -> None:
    """In a process of its own: LC_NUMERIC is process-wide."""
    name = _comma_locale()
    if name is None:
        pytest.skip("no decimal-comma locale installed")
    floats = str(FIXTURE.parent / "fill-array.dex")
    script = (
        "import dexllm, locale, sys\n"
        f"locale.setlocale(locale.LC_NUMERIC, {name!r})\n"
        f"d = dexllm.DexKit({str(FIXTURE)!r})\n"
        "print(d.decompile_class('LDoubles;'))\n"
        f"f = dexllm.DexKit({floats!r})\n"
        "print(f.decompile_method('LF;->floats()[F'))\n"
    )
    run = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert "double HALF = 0.5;" in run.stdout
    assert dk.decompile_class("LDoubles;") in run.stdout
    assert "{0f, 1f, 0.5f, Float.NaN}" in run.stdout
