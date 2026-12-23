"""scripts/javac_gate.py sees what compiling whole classes cannot (dexllm#105).

Both blind spots, each with a method that compiles under one build and not the
other: a wrong type fed by a call into the app's own code, whose signature only
the stubs know; and a sibling that does not even parse, which would stop its
class before anything in it is checked.
"""

from __future__ import annotations

import importlib.util
import pathlib
import shutil

import pytest

import dexllm._dexkit_core as core

SCRIPT = pathlib.Path(__file__).parents[1] / "scripts" / "javac_gate.py"
APP = "Lapp/Main;"
SHAPES = {
    APP: (
        1,
        "Ljava/lang/Object;",
        [],
        [],
        [("size", "()I", 2), ("a", "()Z", 1), ("b", "()V", 1)],
    ),
    "Lapp/Main$Hook;": (0x601, "Ljava/lang/Object;", [], [], []),
}
GOOD = "\npublic boolean a()\n{\n    return (this.size() == 0);\n}\n"
WRONG = "\npublic boolean a()\n{\n    return this.size();\n}\n"
BROKEN = "\npublic void b()\n{\n    if () {\n}\n"
UNDECLARED = "\npublic boolean a()\n{\n    return v1_2;\n}\n"
FAILED = "// DECOMPILE ERROR: too deep"
MEMBER = "\npublic boolean a()\n{\n    return (((app.Main.Hook) ((Number) null)) != null);\n}\n"
MARKED = GOOD.replace("a()", "a()  // control flow differs from the bytecode")
LOOKUP = "\npublic boolean a()\n{\n    return this.gone();\n}\n"


@pytest.fixture
def gate(monkeypatch):
    if not (shutil.which("java") and shutil.which("javac")):
        pytest.skip("no JDK")
    spec = importlib.util.spec_from_file_location("javac_gate", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "android_jar", lambda: "")

    def run(rows, fail=()):
        def changed(builds, sources, tmp, failed):
            failed.extend(fail)
            yield "app.apk", SHAPES, rows, [t for p in rows.values() for t in p]

        monkeypatch.setattr(module, "changed", changed)
        return module.main("off", "on", ["app.apk"])

    return run


def test_a_type_only_the_app_declares_is_checked(gate, capsys) -> None:
    rows = {f"{APP}->a()Z": (GOOD, WRONG), f"{APP}->b()V": (BROKEN, BROKEN)}
    assert gate(rows) == 1
    out = capsys.readouterr().out
    assert f"BROKE app.apk {APP}->a()Z" in out
    assert "prob.found.req" in out
    assert "->b()V" not in out  # broken before as well


def test_a_repair_is_not_a_break(gate, capsys) -> None:
    assert gate({f"{APP}->a()Z": (WRONG, GOOD)}) == 0
    assert "clean methods 0 -> 1" in capsys.readouterr().out


def test_a_failed_lookup_is_not_counted(gate, capsys) -> None:
    assert gate({f"{APP}->a()Z": (GOOD, LOOKUP)}) == 0
    assert "clean methods 1 -> 1" in capsys.readouterr().out


def test_a_member_interface_is_an_interface(gate, capsys) -> None:
    assert gate({f"{APP}->a()Z": (WRONG, MEMBER)}) == 0
    assert "clean methods 0 -> 1" in capsys.readouterr().out


def test_a_marker_on_the_header_is_not_the_methods_fault(gate, capsys) -> None:
    """It is a ``//`` comment, and swallowed the brace put after it."""
    assert gate({f"{APP}->a()Z": (WRONG, MARKED)}) == 0
    assert "clean methods 0 -> 1" in capsys.readouterr().out


def test_a_source_that_dies_fails_the_run(gate) -> None:
    assert gate({f"{APP}->a()Z": (WRONG, GOOD)}, fail=["app.apk"]) == 1


def test_an_undeclared_local_is_not_a_failed_lookup(gate, capsys) -> None:
    assert gate({f"{APP}->a()Z": (GOOD, UNDECLARED)}) == 1
    assert "cant.resolve" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["", FAILED])
def test_a_method_no_longer_written_is_a_break(gate, capsys, text) -> None:
    rows = {f"{APP}->a()Z": (GOOD, text), f"{APP}->b()V": (WRONG, GOOD)}
    assert gate(rows) == 1
    assert f"BROKE app.apk {APP}->a()Z\n      no text" in capsys.readouterr().out


def test_a_real_session_is_captured(tmp_path) -> None:
    """Both captures run in processes of their own; the same build changes nothing."""
    spec = importlib.util.spec_from_file_location("javac_gate", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = str(SCRIPT.parents[1] / "tests" / "data" / "param-copies.dex")
    failed: list[str] = []
    ((src, shapes, rows, texts),) = module.changed(
        [core.__file__, core.__file__], [source], str(tmp_path), failed
    )
    assert (src, rows, failed) == (source, {}, [])
    assert "LCopies;" in shapes
    assert any("Copies.use(" in t for t in texts)
