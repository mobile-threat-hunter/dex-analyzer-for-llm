"""Type-check every method two builds decompile differently, one method at a time.

    python scripts/javac_gate.py OFF.so ON.so [source ...]

A javac run over whole decompiled classes has two blind spots (dexllm#105): one
unparseable method stops the class before attribution, and a call into the app's
own code is "cannot find symbol", so whatever its result feeds is never checked.
This compiles each changed method ALONE, in a class that extends a stub of the
class it came from, against android.jar plus a stub of every class the dex
declares. The stubs are class files written straight from the dex (no Java source
in between, so an obfuscated name or two methods that differ in their return type
only cannot break them), every member public and non-final.

Errors that come from the method being out of its class (a `super(...)` call, a
checked exception no stub declares) are not counted; see NOISE. Exit status 1 when
a method that compiled under OFF no longer does, or has no body any more. Needs a JDK (test time only, like
the jadx oracle) and an android.jar: $ANDROID_JAR, or the newest platform under
$ANDROID_HOME / ~/Android/Sdk. $JAVAC_GATE_TMP moves the work off /tmp;
$JAVAC_GATE_DUMP names a pickle to write every method's errors to.
"""

import collections
import glob
import importlib.machinery
import importlib.util
import os
import pickle
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = "T__"
# Lookup failures and the consequences of standing outside the class.
NOISE = {
    "compiler.err.cant.apply.symbol",
    "compiler.err.cant.apply.symbols",
    "compiler.err.cant.ref.before.ctor.called",
    "compiler.err.cant.resolve",
    "compiler.err.cant.resolve.args",
    "compiler.err.cant.resolve.location",
    "compiler.err.cant.resolve.location.args",
    "compiler.err.call.must.be.first.stmt.in.ctor",
    "compiler.err.doesnt.exist",
    "compiler.err.except.never.thrown.in.try",
    "compiler.err.override.meth",
    "compiler.err.override.meth.doesnt.throw",
    "compiler.err.override.static",
    "compiler.err.ref.ambiguous",
    "compiler.err.unreported.exception.need.to.catch.or.throw",
    "compiler.err.unreported.exception.default.constructor",
}
# A lookup that fails for one of the method's own locals is about its text.
LOCAL = re.compile(r"symbol: +variable [vp]\d+(_\d+)*\b")
PUBLIC, STATIC, SUPER, VARARGS, NATIVE = 0x1, 0x8, 0x20, 0x80, 0x100
INTERFACE, ABSTRACT = 0x200, 0x400
NOT_LOADED = 3


def load(so):
    """Import one build of the binding from its path."""
    loader = importlib.machinery.ExtensionFileLoader("_dexkit_core", so)
    spec = importlib.util.spec_from_file_location("_dexkit_core", so, loader=loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def capture(so, source, out):
    """Write every method text and class shape of `source`, as `so` sees them."""
    try:
        dk = load(so).DexKit([source], lenient=True)
    except RuntimeError as e:
        print(f"  skipped: {e}", file=sys.stderr)
        sys.exit(NOT_LOADED)
    shapes = {}
    for c in sorted(set(dk.list_classes())):
        s = dk.get_class_summary(c)
        shapes[c] = (
            s.access_flags or 0,
            s.superclass_descriptor,
            list(s.interface_descriptors),
            [(f.name, f.type, f.access_flags or 0) for f in s.fields],
            [(m.name, m.proto, m.access_flags or 0) for m in s.methods],
        )
    text = {d: dk.decompile_method(d) for d in sorted(set(dk.list_methods()))}
    Path(out).write_bytes(pickle.dumps((shapes, text)))


class Pool:
    """A class-file constant pool."""

    def __init__(self):
        """Start an empty pool."""
        self.out, self.at = [], {}

    def add(self, tag, body):
        """Return the index of one entry, adding it when it is new."""
        if (tag, body) not in self.at:
            self.out.append(bytes([tag]) + body)
            self.at[tag, body] = len(self.out)
        return self.at[tag, body]

    def utf8(self, s):
        """Return the index of a name (the dex and the class file share MUTF-8)."""
        raw = s.encode("utf-16-be", "surrogatepass")
        units = struct.unpack(f">{len(raw) // 2}H", raw)
        b = b"".join(
            chr(u).encode("utf-8", "surrogatepass") if u else b"\xc0\x80" for u in units
        )
        return self.add(1, struct.pack(">H", len(b)) + b)

    def klass(self, name):
        """Return the index of a class entry."""
        return self.add(7, struct.pack(">H", self.utf8(name)))


def stub(desc, shape, members):
    """One class as a class file: no method carries code, so nothing needs any."""
    flags, parent, interfaces, fields, methods = shape
    pool, name = Pool(), desc[1:-1]
    is_interface = bool(flags & INTERFACE)
    body = struct.pack(
        ">HHH",
        PUBLIC | (INTERFACE | ABSTRACT if is_interface else SUPER | flags & ABSTRACT),
        pool.klass(name),
        pool.klass(parent[1:-1] or "java/lang/Object"),
    )
    body += struct.pack(">H", len(interfaces))
    body += b"".join(struct.pack(">H", pool.klass(i[1:-1])) for i in interfaces)
    body += struct.pack(">H", len(fields))
    for f, kind, access in fields:
        keep = PUBLIC | access & STATIC
        body += struct.pack(">HHHH", keep, pool.utf8(f), pool.utf8(kind), 0)
    methods = [m for m in methods if m[0] != "<clinit>"]
    body += struct.pack(">H", len(methods))
    for m, proto, access in methods:
        code = ABSTRACT if access & ABSTRACT else NATIVE
        keep = PUBLIC | access & (STATIC | VARARGS) | code
        body += struct.pack(">HHHH", keep, pool.utf8(m), pool.utf8(proto), 0)
    # Every member class this one names has to be listed here, itself included.
    inner = b"".join(
        struct.pack(
            ">HHHH",
            pool.klass(m),
            pool.klass(m.rpartition("$")[0]),
            pool.utf8(m.rpartition("$")[2]),
            PUBLIC | STATIC | access & (INTERFACE | ABSTRACT),
        )
        for m, access in members
    )
    if members:
        body += struct.pack(
            ">HHIH", 1, pool.utf8("InnerClasses"), len(inner) + 2, len(members)
        )
        body += inner
    else:
        body += struct.pack(">H", 0)
    head = struct.pack(">IHHH", 0xCAFEBABE, 0, 52, len(pool.out) + 1)
    return head + b"".join(pool.out) + body


def write_stubs(jar, shapes, texts):
    """Write a jar of stubs, a member class wherever the text says `Outer.Inner`."""
    dotted = set()
    for t in texts:
        dotted.update(re.findall(r"[\w$]+(?:\.[\w$]+)+", t))
    spelled = {
        ".".join(d.split(".")[:n]) for d in dotted for n in range(2, d.count(".") + 2)
    }
    names = {c[1:-1] for c in shapes}
    members = set()
    for n in names:
        outer, _, simple = n.rpartition("$")
        if (
            simple
            and outer in names
            and n.replace("/", ".").replace("$", ".") in spelled
        ):
            members.add(n)
    listed = collections.defaultdict(set)
    for n in members:
        listed[n.rpartition("$")[0]].add(n)
    with zipfile.ZipFile(jar, "w") as z:
        for c, shape in shapes.items():
            if c.startswith("Ljava/"):
                continue
            # A class file lists every member class it names, enclosing ones included.
            needs = set(listed[c[1:-1]])
            _, parent, interfaces, fields, methods = shape
            named = [
                c,
                parent,
                *interfaces,
                *(f[1] for f in fields),
                *(m[1] for m in methods),
            ]
            for n in re.findall(r"L([^;]+);", "".join(named)):
                while n in members:
                    needs.add(n)
                    n = n.rpartition("$")[0]
            z.writestr(
                c[1:-1] + ".class",
                stub(c, shape, [(n, shapes[f"L{n};"][0]) for n in sorted(needs)]),
            )
    return members


def unit(desc, text, shape, members):
    """Return the method in a class of its own, a subclass of the one it was in."""
    owner = desc.partition("->")[0][1:-1]
    package, _, simple = owner.rpartition("/")
    parent = owner.replace("/", ".")
    if owner in members:
        parent = (
            package.replace("/", ".") + "." * bool(package) + simple.replace("$", ".")
        )
    text = text.replace(parent + ".this", UNIT + ".this")
    count = iter(range(1 << 30))
    text = re.sub(r"(catch \([^\n]*) _\)", lambda m: f"{m[1]} e__{next(count)})", text)
    head, brace, rest = text.partition("{")
    if "-><clinit>(" not in desc:
        head = (
            "public "
            + re.sub(
                r"\b(private|protected|public|final|synthetic|bridge|varargs) ",
                "",
                head,
            ).strip()
            + "\n"  # the header may end in a `//` marker
        )
        if "-><init>(" in desc:
            head = re.sub(r"[^\s(]+\(", UNIT + "(", head, count=1)
    kind = "implements" if shape[0] & INTERFACE else "extends"
    start = f"package {package.replace('/', '.')};\n" if package else ""
    return f"{start}abstract class {UNIT} {kind} {parent} {{\n{head}{brace}{rest}\n}}\n"


def android_jar():
    """Return the framework to compile against."""
    if os.environ.get("ANDROID_JAR"):
        return os.environ["ANDROID_JAR"]
    sdk = os.environ.get("ANDROID_HOME") or os.path.expanduser("~/Android/Sdk")
    jars = glob.glob(sdk + "/platforms/android-*/android.jar")
    if not jars:
        sys.exit("no android.jar: set $ANDROID_JAR or $ANDROID_HOME")
    return max(
        jars,
        key=lambda j: [int(n) for n in re.findall(r"\d+", j.split("android-")[-1])],
    )


def changed(builds, sources, tmp, failed):
    """Yield (source, shapes, {method: (off text, on text)}, all texts) per source.

    A build that dies on a source puts it in `failed`; one that neither can
    load (no dex in it) is passed over.
    """
    seen = set()
    for i, source in enumerate(sources):
        got = []
        for n, so in enumerate(builds):
            out = f"{tmp}/{i}.{n}.pkl"
            code = subprocess.run(
                [sys.executable, __file__, "--capture", so, source, out]
            ).returncode
            if code:
                if n or code != NOT_LOADED:
                    print(f"FAILED {source}: exit {code} under {so}")
                    failed.append(source)
                break
            got.append(pickle.loads(Path(out).read_bytes()))
            os.unlink(out)
        if len(got) < 2:
            continue
        (_, off), (shapes, on) = got
        rows = {}
        for d in on:
            pair = (off.get(d, ""), on[d])
            if pair[0] != pair[1] and (d, pair) not in seen:
                seen.add((d, pair))
                rows[d] = pair
        yield source, shapes, rows, on.values()


def written(text):
    """Whether a build wrote the method at all."""
    return bool(text) and "// DECOMPILE ERROR" not in text


def main(off, on, sources):
    """Compare two builds; return the exit status."""
    base = sources or sorted(
        glob.glob(str(ROOT / "test_apk/APK/*.apk"))
        + glob.glob(str(ROOT / "test_apk/APK/*.dex"))
        + glob.glob(str(ROOT / "tests/data/*.dex"))
        + glob.glob(str(ROOT / "tests/data/*.apk"))
    )
    framework, index, ids, failed, gone = android_jar(), [], [], [], []
    with tempfile.TemporaryDirectory(dir=os.environ.get("JAVAC_GATE_TMP")) as tmp:
        for n, (source, shapes, rows, texts) in enumerate(
            changed((off, on), base, tmp, failed)
        ):
            jar = f"{tmp}/{n}.jar"
            if not rows:
                continue
            old = (o for o, _ in rows.values())
            members = write_stubs(jar, shapes, [*texts, *old])
            for d, pair in rows.items():
                shape = shapes.get(d.partition("->")[0])
                if written(pair[0]) and not written(pair[1]):
                    gone.append((source, d))
                if shape is None or not all(pair):
                    continue
                for half, text in enumerate(pair):
                    path = f"{tmp}/{len(ids)}.{half}.java"
                    Path(path).write_text(
                        unit(d, text, shape, members), "utf-8", "replace"
                    )
                    index.append(f"{len(ids)}.{half}\t{jar}:{framework}\t{path}")
                ids.append((source, d))
        Path(f"{tmp}/index").write_text("\n".join(index))
        exe = [
            str(Path(__file__).with_name("JavacGate.java")),
            f"{tmp}/index",
            f"{tmp}/out",
        ]
        jobs = str(min(8, os.cpu_count() or 1))
        subprocess.run(["java", "-Xmx8g", *exe, jobs], check=True)
        result = [collections.defaultdict(list), collections.defaultdict(list)]
        done = collections.Counter()
        for row in Path(f"{tmp}/out").read_text("utf-8").split("\n")[:-1]:
            key, code, *rest = row.split("\t")
            i, half = map(int, key.split("."))
            if code == "DONE":
                done[half] += 1
            elif code not in NOISE or LOCAL.search(rest[-1]):
                result[half][i].append((code.replace("compiler.err.", ""), *rest))
    totals = [collections.Counter(e[0] for v in r.values() for e in v) for r in result]
    print(f"{len(ids)} changed methods; compiled {done[0]} / {done[1]}")
    clean = [len(ids) - len(r) for r in result]
    print(
        f"clean methods {clean[0]} -> {clean[1]}; errors {totals[0].total()} -> {totals[1].total()}"
    )
    for k in sorted(totals[0] | totals[1], key=lambda k: totals[0][k] - totals[1][k]):
        print(f"{totals[0][k]:7} {totals[1][k]:7}  {k}")
    broke = [i for i in result[1] if i not in result[0]]
    for i in broke:
        print(f"BROKE {os.path.basename(ids[i][0])} {ids[i][1]}")
        for e in result[1][i][:3]:
            print("     ", *e)
    for source, d in gone:
        print(f"BROKE {os.path.basename(source)} {d}\n      no text")
    if os.environ.get("JAVAC_GATE_DUMP"):
        dump = [
            (ids[i], result[0].get(i, []), result[1].get(i, []))
            for i in range(len(ids))
        ]
        Path(os.environ["JAVAC_GATE_DUMP"]).write_bytes(pickle.dumps(dump))
    lost = 2 * len(ids) - sum(done.values())
    return 1 if broke or gone or lost or failed else 0


if __name__ == "__main__":
    if sys.argv[1] == "--capture":
        capture(*sys.argv[2:])
    else:
        sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3:]))
