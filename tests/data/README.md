# tests/data — the one committed sample

The regression corpus lives in `test_apk/`, which is **gitignored** (binary APKs,
fetched separately). CI therefore has no APK and every corpus-dependent test
skips there. That leaves one thing unguarded: the rule that a
**`$DEXLLM_TEST_APK` narrowing must SKIP, never fail** (dexllm#46). The
corpus-less run cannot catch a regression of it — it skips at the fixtures,
before a single non-vacuity floor is reached — so CI runs the suite once more,
narrowed to the sample here.

| file | size | what it is |
|---|---|---|
| `multidex.apk` | 1,233 B | 2 dexes, 2 classes, no `AndroidManifest.xml` |
| `invoke-custom.dex` | 31,732 B | 29 `method_handle_item`s, `invoke-custom`, annotations |
| `method_handles.dex` | 28,228 B | 16 `invoke-polymorphic` sites, all in ONE of its 24 classes |
| `invoke-polymorphic.dex` | 1,160 B | 1 `invoke-polymorphic/range` (7 registers) + 2 `invoke-polymorphic` |
| `const-method-handle.dex` | 2,524 B | the only `const-method-type` anywhere in reach |
| `multidex-container.dex` | 1,468 B | the only **v41 CONTAINER** in reach — 2 slices sharing one data section |
| `permissive-tls.dex` | 4,872 B | 13 classes: 4 provably permissive TLS components, 2 that check, 3 duck-typing traps, a sub-interface and its invisible implementor, 2 installers |
| `bool-return.dex` | 2,236 B | 16 methods, one per branch of the dexllm#86 decision: three shapes the `Z` return type must FIX, two controls with identical bytecode and a different return type, and craft bases that each trip exactly ONE guard (an ordered compare, an array index, an array-creation size, a non-0/1 constant, an arithmetic def, an `iput` and an `sput` value, an array-store value, a wide local) |
| `literal-escapes.dex` | 1,448 B | 16 string constants, one per branch of the Java literal-escaping rule, each rendered BOTH as a `static_values` initializer and as a `const-string` |
| `component-bases.dex` | 8,792 B | 32 classes, one per branch of `find_component_subclasses`: a depth-2 chain through an app abstract class, a chain through a FRAMEWORK intermediate no dex declares (`TileService`), the `ZygotePreload` interface root reached directly and through an app interface, two `Service`s without a public no-arg constructor, a `Service` constructed only through a subclass's `super()`, an anonymous receiver handed to `registerReceiver`, a receiver constructed inside an UNRELATED class's constructor, a public class with a PRIVATE no-arg constructor, a service constructed twice in one method, a class on which BOTH a class root and the interface root hold, a constructor delegating `this(...)`, two known-SDK non-component parents (`View`, `Thread`), and a parent compiled then EXCLUDED from the dex (the `unresolved` shape) |
| `fp-reuse.dex` | 4,232 B | 45 methods for dexllm#88, a float/double constant sharing a register version with an int. 21 POSITIVES: the corpus shape (`LookupTableInterpolator.getInterpolation`, byte for byte) and its `double` twin, a field store, one method per float-USE position with that position as the ONLY use (return F/D, `cmp`, `neg`, `float-to-int`, `add`, an `F` argument, `sput`, `iput`, `aput` into `float[]`), a parameter declared `F`, a reference-typed register (`drawShadow`), a move cycle, two move-only sources (one into an already-`float` destination), a float moved into a register DAD leaves unsplit, a destination adopted forward, and a float parameter as a move source. 19 NEGATIVES that must stay `int`: a genuine int flag, a constant used as both, an int-producing def, an `int` field, an `int[]` element, a parameter declared `I`, two lenient-only width shapes, and eleven from review findings (one register at a float AND an int position of one instruction, twice; an int use behind a move, three ways; a `cmp` result; a forward orphan; a 0 into an `Integer`, twice; a plain move into a reference; a float operand under an `int` arithmetic result). Plus a pure move cycle with no producer and four sinks |
| `int-reuse.dex` | 16,144 B | 52 methods for dexllm#94, an INT value whose register version DAD's last-write typing left with the wrong width or class. POSITIVES: an `I`-returning call into a register later reused for a float (the corpus `LookupTableInterpolator` shape), the same call used only in int arithmetic, an UNSPLIT register whose `move` copied a stale `double` (`QuantizerWu`), plain `move`s that copied a stale `long` (`ActionMenuView`) and a stale `float` (`ConstraintLayout`), a constant beside a `char` / `byte` producer (or `int` when it does not fit), and the boolean-dataflow shapes: a `flag |= cond` chain, a `Z` through a move chain, a shortcut / parked / loop flag, a constant shared by moves (`SwitchCompat.stopDrag`, register for register) an unwritten `boolean` parameter in a bitwise op and in an `if-eqz`, a constant beside a NESTED boolean bitwise op, twelve `!b` versions of one source (the dataflow's visiting order), a boolean xor tested by `if-eqz` (`!(a ^ b)`), a cycle of constant-only versions, a two-use constant-like register, and a 0/1 flag tested by `if-eqz` before it is moved into a flag; from review, a compound `v ^= true` / `v &= false`, a 300-diamond boolean ladder (deeper than any round cap) and a 30-diamond ladder of constant-only moves (whose reaching values double per level if kept as a list — the guard decompiles it in a memory-capped child), and a ladder of constant-only moves into a boolean whose register names cross the sorted order. NEGATIVES, every one from a mutant, a corpus regression or a review finding: a `byte` result joined with an `int` producer stays `int`, `Z` and `I` merge to `int` in either order and through `==`, `byte` and `short` merge to `short`, a `Z` used in arithmetic stays `int`, an int passed through a move stays `int`, a lone constant matched against a container (`containerMatch`) is not a claim on its source, a bitwise of constants alone and a `2` beside a boolean stay numbers, `b ? 0 : 1` returned from an `int` method stays `(b ^ 1)`, plain moves from DISAGREEING sources keep their type, a genuine `long` index stays `long`, a `byte` beside 200 widens to `short` and beside 40000 to `int`, a constant-like register reaching 0 or 200 is not taken into the `byte` it is moved into, a demotion by the consistency closure travels on through the move it feeds, the closure's answer does not depend on the order of a version's defs (`defOrder`), and a constant-like source typed from a destination rises with it (`raisedDest`); from the third review round, a bitwise def whose constant cannot be a boolean (`skipBit` / `skipBit2`: `2`, `7`) is `int` even while its other operand is unresolved, a lone constant moved into a slot carries its VALUE rather than its parked register's type (`parkedConst`, the GMS SafeParcelable shape) and is still checked (`parkedTwo`), and a flag whose every def is such a move still takes the parked registers' type (`loneHint`) |
| `typed-positions.dex` | 7,140 B | 59 methods for dexllm#102, an untyped constant or a flag register at a position whose DECLARED type is boolean / a reference / byte-short-char. One method per position x type (a `Z` and a reference argument, a `char` / `byte` / `short` argument, a constructor, `iput` / `sput` of a flag and of `null`, `aput-boolean` / `aput-object`, `throw`, `check-cast`, returns), `mixed` (ONE register passed at a `Z` and an `I` parameter of ONE call, which is why a constant's type cannot live on its IR node), the variable half (`varZ` / `varField` / `varAput`), and the four shapes review and measurement found: `loneConstUses` (AdapterHelper — numeric uses only a constant reaches), `forwardMove` / `forwardKeep` (CoordinatorLayout — both ends of a move), `componentRefused` (int-reuse `sharedConst` — a component with an int member is left whole), `mixedWidthSources` (Tx3gDecoder — a stale `float` destination of an `{I, Z}` move), and `eqneLone` (`v == 5` reached only by a constant); from review, `flagChain` (200 flag moves — one component, typed whole), `compNum` (a component member used as a number refuses the whole component), `sputSeed` (`sput-boolean` as a source), `mixedWidthIntSource` (a width-joined destination with a real int source stays int) and `zThenIntReturn` (a number return type rules `Z` out); for dexllm#109, `argNullAmbiguous` / `argNullSpecific` / `argNullArray` with two overload pairs a bare `null` cannot tell apart (`takeAmb(String)` / `takeAmb(Object[])` is ambiguous; `takeSpec(Object)` / `takeSpec(String)` silently picks the wrong one). NEGATIVES: an `int` / `char` assignment position, `takeZ(2)` / `takeRef(1)`, values Java cannot spell there, and `takeB(200)` / `takeS(40000)` / `append(-1)`, where a narrowing cast would change the value |

`multidex.apk` is deliberately the WORST case, not a convenient one: it is the
sample that produced 17 of the failures in dexllm#46 (no `switch` header, no
boolean-literal assignment, no constant-only indicator, no interface method, no
control-bearing literal, and — being manifest-less — `identify().is_apk == False`).
A suite that stays green on it is a suite whose floors skip instead of failing.

The narrowed leg reaches **254** tests in CI where the corpus-less run reaches
111 (260 / 114 locally, where the optional `mcp` / `fastapi` / dev extras are
installed), so it also adds real coverage where CI had none.

`multidex-container.dex` is here because the v41 CONTAINER format is where the
verifier's span rule stops being per-dex: `ComputeDataRange` gives every slice the
whole container, since siblings SHARE a data section (this file's slice 0 has
`file_size` 564 and `string_ids_off` 684 — outside its own file_size, and legally
so). dexllm#59 walks the method_handle section's contents, and a first cut bounded
that walk by the slice's own `file_size / 8`; a reviewer took THIS file, appended a
shared section and nothing else, and found the crossover was exactly that bound —
70 entries accepted, 71 rejected, and the sibling rule then took the whole
container down. The fix that replaced it rejects nothing, and the guard that pins
it needs a genuine v41 container: a faked one (a v038 dex with `header_size`
patched to 120) overwrites the bytes after the header, so it can pin the REJECT
direction but never the ACCEPT one.

`invoke-custom.dex` is here for a different reason: it carries a **method_handle
section**, and *nothing* in the gitignored corpus does (0 of its 36 dexes). Two
properties can only be tested with one:

* the SUCCESS path of dexllm#57 — a `0x16 METHOD_HANDLE` `encoded_value` whose
  index actually resolves, i.e. what makes a real API-26+ dex load rather than
  throw. Every craft on a section-less dex exercises only the out-of-range throw.
* the dexllm#57-review CRITICAL — an inflated `method_handle` map count made
  `ArrayView`'s bound useless and read ~134 MB past the file (SIGSEGV on a
  `verify()`-valid dex). Crafting that needs a section to inflate.

Both guards craft it IN PLACE and length-preservingly, so the committed bytes are
never the thing under test — the file is the only available *carrier* of a
method_handle section.

`literal-escapes.dex` is the second fixture in this repo that was WRITTEN rather
than copied (`permissive-tls.dex` was the first), so its source is committed beside
it and the toolchain is named below. dexllm#83's defect was that `decompile_class`
carried TWO string-literal escapers which disagreed, and no corpus sample can pin
the fix: a value where the two escapers AGREE proves nothing, and which characters
a given APK happens to carry is an environment fact. Its eleven values are one per
branch of the rule - the controls Java has no short escape for, the C1 and
separator characters one escaper rendered raw and the other escaped, a quote and a
backslash (dexllm#22's property), a readable-BMP character and a surrogate pair.

Each is a compile-time constant, so javac stores it in a `ConstantValue` attribute
(d8 -> `static_values`, the `0x17 STRING` encoded_value arm) AND inlines every READ
of it as a `const-string` (the method-body arm). `all()` returns an ARRAY rather
than a concatenation precisely so javac cannot fold the values into one literal.
So the class carries BOTH renderings of every value, which is what lets a test
compare them - the issue's own evidence, in a committed file.

It began with ELEVEN values and that was not enough. An adversarial review built two
mutants that passed the entire suite: one that emits NO initializer for an empty
value (the dexllm#64 shape - and the corpus oracle cannot see it, because it
validates only the declarations that are PRESENT), and one that re-escapes DEL in
the declaration alone (dexllm#83's own defect, and DEL and non-U+0085 C1 occur **0
times in all 6,426 corpus declarations**, so nothing but a fixture reaches them).
TAB, DEL, C1, APOS and EMPTY were added for exactly those two holes.

`method_handles.dex` is here for the third variant of the same reason, and it is
used UNMODIFIED rather than crafted. dexllm#61 taught four separate gates that
`invoke-polymorphic` (0xFA/0xFB) carries a method reference; the committed
`invoke-custom.dex` does have two such sites, but in blocks that also contain an
ordinary invoke — so reverting the CFG "this block needs the extractor" mark is
**masked** there (measured: `resolve_call_args` stays at 2). On this file the same
revert takes it from 10 to **0**, which is the only behavioural evidence that gate
is load-bearing. The gitignored corpus has 0 `invoke-polymorphic` sites, so nothing
in it can substitute.

Its 16 sites are **all in `Lcom/code_intelligence/jazzer/api/Jazzer;`** (10
`autofuzz` overloads, one site each at offset 0x4), so it is a weaker fixture for
anything block- or class-structural than a raw site count suggests — and every one
of them is arity 3. That is why the third file is here.

`invoke-polymorphic.dex` carries the half nothing else does. Both reviews of
dexllm#61 found independently that **0xFB (`invoke-polymorphic/range`) had zero
behavioural coverage anywhere in the repo** — not in the other two fixtures, not in
the corpus, and not in dexllm#58's verifier guard, which is 0xFA-only. Two mutants
survived the whole suite because of it: moving `case 0xFB` into the 45cc arm (the
source guard sees the arms' union), and excluding 0xFB with a negated clause while
leaving its `op == 0xfb` literal in place. This file kills both — its single range
site has a **7-register window** that the arm swap collapses to empty. It also
carries the only 45cc with **A=5**, i.e. the only one where the G nibble is a real
argument rather than padding.

`const-method-handle.dex` is here for dexllm#66, which taught `emit_index` five
index kinds that used to render a bare `@N`. Three of them had a carrier already
(`invoke-custom.dex` has 46 `invoke-custom`, `method_handles.dex` has 2
`const-method-handle`); **`const-method-type` (0xFF, `kIndexProtoRef`) had none** —
0 sites across the gitignored corpus, the other three fixtures and `multidex.apk`.
It is also the one kind that is fully RESOLVED rather than labelled, so without a
carrier the difference between resolving the proto and printing another label was
unobservable. Used UNMODIFIED.

Note what it does NOT close, checked rather than assumed: dexllm#60 records a
mutant it could not kill — taking a polymorphic call's return type from the
signature-polymorphic DECLARATION instead of the call site — and says it needs "a
fixture with a live, non-`Object`, non-void polymorphic result". This file has
exactly that shape (`(Ljava/lang/Object;)Ljava/lang/Class;` followed by
`move-result-object`), and it still does not kill the mutant: `RegisterPropagation`
inlines the result straight into a `StringBuilder.append(Object)` argument, so the
type never reaches a declaration and both return types render identically.
`polymorphic-result.dex` closes it.

`polymorphic-result.dex` (md5 `2657fb522a270bfa05b102b31330f8fa`) is assembled from the
committed `polymorphic-result.smali` with smali (the copy bundled in jadx 1.5.3,
API level 26). One method: an `invokeExact` whose call site returns `int`, read
twice, so the result stays in a local and its declared type is observable. It is
part of this project and carries this project's licence.

`permissive-tls.dex` is here because the gitignored corpus carries **0** classes
implementing `javax.net.ssl.HostnameVerifier` — dexllm#53's whole subject — so the
half of the detector that reads a `verify` body could not be exercised on any real
input, and neither could the thing that separates a detector from a lister: the
NEGATIVE controls. **Every class in it earns its place, and eight of the thirteen were added because
a mutant walked through the first cut of the guards.** `PermissiveVerifier` and
`PermissiveTrust` are the positives; `CheckingVerifier` and `CheckingTrust` the
negatives; `PermissiveBoth` implements BOTH interfaces and is the only class
yielding two rows, without which the documented row sort's second component is
unobservable; `PermissiveVerifier` also carries a non-constructor method and TWO
constructors whose callers arrive UNSORTED, without which the `<init>` filter, the
caller dedupe and the caller sort in `_constructed_in` are each a no-op;
`DuckTrust`, `ExtTrust` and `InheritTrust` are the three Conscrypt duck-typing
traps an adversarial review built — an empty 2-argument `checkServerTrusted`
beside a 3-argument sibling that pins or throws, the last of them reachable ONLY
through the superclass test; and `SubVerifier` / `SubAllowAll` are a sub-interface
and its implementor, which pins both that an interface is not reported as a
component and that its implementor is the documented bound (dexllm#78).

Two installers construct the permissive ones through the PLATFORM APIs, so the
same file also carries `CUSTOM_TLS_TRUST == 4` and a `constructed_in`
cross-reference — which is what lets one test state the issue:
`summarize_capabilities` reports the app supplies its own trust decision, and only
the detector says which decisions accept everything.

It was the first fixture here that was AUTHORED rather than copied
(`literal-escapes.dex` is the second, `bool-return.dex` the third), so its source is
committed beside it (`permissive-tls.java`) and it is re-derivable:

```
javac -source 8 -target 8 -d cls permissive-tls.java     # javac 17.0.17
d8 --min-api 26 --release --output out cls/*.class       # D8 8.6.2-dev, build-tools 35.0.0
```

`literal-escapes.dex` is re-derivable the same way (the class is `public`, so the
source has to be copied to `LiteralEscapes.java` first):

```
cp literal-escapes.java LiteralEscapes.java
javac -encoding UTF-8 -d cls LiteralEscapes.java      # javac 17.0.17
d8 --release --min-api 26 --output out cls/LiteralEscapes.class
```

`bool-return.dex` likewise (the class is `public`, so the source is copied to
`BoolReturn.java` first):

```
cp bool-return.java BoolReturn.java
javac -d cls BoolReturn.java                          # javac 17.0.17
d8 --release --min-api 26 --output out cls/BoolReturn.class
```

Its shape was decided by the MUTATION MATRIX, not up front: three of its methods
exist because a mutant survived, and each time the cause was the same — a craft
base refused by TWO guards lets either mutant live, so `cmpUsed`, `newArraySize`
and `fieldStoreInstance` were added to isolate `int_use_vids`,
`int_required_vids` and the `iput` arm of `prim_use_vids` respectively.

`component-bases.dex` is the fourth authored fixture. It compiles against
`android.jar` (every class extends a framework type), and ONE class is compiled
and then left out of the dex on purpose — `Orphan extends
com.example.missing.Vanished` — so that a parent in no loaded dex and not in the
SDK exists, which is the `unresolved` shape no corpus sample offers. Its classes
are PUBLIC STATIC members of one public outer class (`ComponentBases$…`): javac
allows one top-level public class per file, and `is_instantiable` is ART's
`Class.newInstance` predicate — a PUBLIC class with a public no-arg constructor —
so a file of package-private classes would make every row non-instantiable.
`PkgClass` drops `public` on the class alone, which is the half a
constructor-only predicate cannot see:

```
cp component-bases.java ComponentBases.java
javac -source 8 -target 8 -cp $SDK/platforms/android-36/android.jar \
      -d cls Vanished.java ComponentBases.java              # javac 17.0.17
rm cls/com/example/missing/Vanished.class
d8 --release --min-api 26 --output out $(find cls -name '*.class')   # D8 8.10.9-dev, build-tools 36.0.0
```

where `Vanished.java` is `package com.example.missing; public class Vanished {}`.

`fp-reuse.dex` is the fifth authored fixture and the first written in **smali**
rather than Java. dexllm#88's defect needs a float constant and an int to share ONE
register version that meets at a use, and d8 never produces that from Java: it
duplicates a `return` into every predecessor (`return 1f` on one path, the index
arithmetic on another), so the registers never merge. The corpus shape comes from
older `dx` output; the smali here reproduces it byte for byte. The isolated-source
methods each carry TWO constant defs so RegisterPropagation cannot inline the
register away — the one use left is the only thing that can prove it a float,
which is what lets a mutant that drops one position be killed by one method.
Like `bool-return.dex`, its shape was decided by the mutation matrix and the
reviews: nineteen of its methods exist because a mutant survived, a reviewer
built an input that turned valid Java invalid, or a fix for one of those
measurably over-blocked. The smali assembler IS
byte-reproducible (rebuilt twice, identical md5):

```
java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main \
     a fp-reuse.smali -o fp-reuse.dex                   # smali 3.0.9, OpenJDK 21.0.6
```

`negative-statics.dex` is the sixth (dexllm#91): one `static final` per branch of
the integer-family `encoded_value` rule — SHORT / INT / LONG sign-extend from
`value_arg + 1` bytes, CHAR zero-extends. d8 encodes each value in the fewest
bytes that hold it SIGNED, so the byte count is part of the shape: `-1` is a
single `ff`, a positive `128` needs `80 00` (the control that must stay
positive), `Long.MIN_VALUE` takes eight and `-(1L << 32)` five. No committed
fixture carried a negative static initializer before it. `all()` READS every
constant, and javac inlines each read as a `const*` instruction, so the same
values also reach the Java view through the method body's reader - the second
view the cross-view guard compares against. The class is `public`:

```
cp negative-statics.java NegativeStatics.java
mkdir -p cls out                                        # d8 needs an EXISTING output dir
javac -source 8 -target 8 -d cls NegativeStatics.java   # javac 17.0.17
d8 --release --min-api 26 --output out cls/NegativeStatics.class   # D8 8.10.9-dev, build-tools 36.0.0
```

d8 is not byte-reproducible across versions, so the committed bytes are the
artefact and the source is the statement of intent — which is why every guard
pins the exact rendering it depends on rather than trusting a rebuild.

`int-reuse.dex` is the seventh, and the second in **smali**, for the same reason
as `fp-reuse.dex`: every shape needs a register whose LAST write has the wrong
width for one of its versions, which depends on register reuse and on the order
`Construct`'s bfs builds the blocks — the `:exit` / `int-to-long` block is the
fall-through child, so it is built before the block holding the `move` that
copies its type. Java cannot pin either. Byte-reproducible (rebuilt twice,
identical md5 `9e2926be`):

```
java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main \
     a int-reuse.smali -o int-reuse.dex                 # smali 3.0.9, OpenJDK 17.0.17
```

## Provenance

`multidex.apk` is byte-identical (md5 `627622df6a7557fd0b85fdde6fccb7ad`) to
[androguard](https://github.com/androguard/androguard)'s own test data,
`tests/data/APK/multidex.apk`, which is also where `test_apk/`'s corpus comes
from. androguard is licensed **Apache-2.0**, the same licence as this project.

`invoke-custom.dex` is byte-identical (md5 `3cbe61c0d2eb9ae9df5e05013b3ba119`) to
AOSP's `art/test/dexdump/invoke-custom.dex` — dexdump's own regression input,
also **Apache-2.0**. This repo already used that directory as a
spec reference (`multidex-container.dex` for the v41 container work) before
copying anything out of it; this was the first.

`method_handles.dex` is byte-identical (md5 `b7b3414ac12878c016e0e2fa9c921c47`) to
AOSP's `tools/dexter/testdata/method_handles.dex` — dexter's own test input, also
**Apache-2.0**.

`multidex-container.dex` is byte-identical (md5 `c6621661ee9ef06c9af6aab68d5d9230`) to AOSP's
`art/test/dexdump/multidex-container.dex`, from the same directory and also
**Apache-2.0** — the file this repo had already been using as its v41 spec
reference from outside the tree, now committed so the guard that needs it runs in
CI.

`invoke-polymorphic.dex` is byte-identical (md5 `fd1f7a6de8a8b3ddd498264c411fedac`)
to AOSP's `art/test/dexdump/invoke-polymorphic.dex`. `const-method-handle.dex` is
byte-identical (md5 `8d5213617dd2b2a0f746be290312bc99`) to AOSP's
`art/test/dexdump/const-method-handle.dex`, from the same directory and also
**Apache-2.0**. Note that dexter ships a file
of the same name which is NOT usable here — it fails this repo's verifier with
`code: outs_size > registers_size`. See [LICENSE](../../LICENSE).

`permissive-tls.dex` (md5 `6bfd1b0eab88387fe832f244e373efe2`) is the one file here
NOT copied from anywhere: it was written for dexllm#53 and compiled from the
committed `permissive-tls.java` with the toolchain named above. It is part of this
project and carries this project's licence.

`typed-positions.dex` (md5 `d2c66fb2b22730816a3178ac425af3c6`) was written for
dexllm#102 and assembled from the committed `typed-positions.smali` with the smali
3.x assembler bundled in jadx 1.5.0 (`java -cp jadx-1.5.0-all.jar
com.android.tools.smali.smali.Main a --api 26 -o typed-positions.dex
typed-positions.smali`). It is part of this project and carries this project's
licence.

`fp-reuse.dex` (md5 `4c70add950421bd9d70ac81b012f50d0`) was written for dexllm#88
and assembled from the committed `fp-reuse.smali`. It is part of this project and
carries this project's licence.

`cfg-shapes.dex` (md5 `e3120298c2e10d56357e63c35c36f51d`) was written for dexllm#113 and assembled from the
committed `cfg-shapes.smali` with the smali 3.0.9 assembler bundled in jadx 1.5.3
(`java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main a cfg-shapes.smali
-o cfg-shapes.dex`, OpenJDK 17.0.17). `hasCallback` is tvleanback's
`MediaSessionCompatApi21.hasCallback` register for register — an `if` with no
follow whose false arm is a return block the true arm also reaches;
`sharedDefault` is a packed-switch whose case 3 IS its default; `caseIf` is a
follow-less if inside a case whose false arm is the switch follow; `fallDefault` a
default that is case 3's block and falls through into case 4. It is part of this
project and carries this project's licence.

`double-literals.dex` (md5 `2556d804e04925591347a2a30d0ada8f`) was written for dexllm#118
and assembled the same way (`-a 26`) from the committed `double-literals.smali`: a
whole `double`, `-0.0` among them, at a return, an argument, a negation, a division
of two constants, an array payload and a static initializer, and loops that add
the bits 1 beside ones that add a real one, a two, and `|= 1`. It is part of this project and carries this project's licence.

`long-literals.dex` (md5 `89fb3ba54f294cc4c25a6c3c9091d5e7`) was written for dexllm#92
and assembled from the committed `long-literals.smali` with the smali 3.0.9
assembler bundled in jadx 1.5.3 (`java -cp jadx-1.5.3-all.jar
com.android.tools.smali.smali.Main a long-literals.smali -o long-literals.dex`,
OpenJDK 17.0.17). One method per position a `long` constant is rendered in
(an overloaded `(J)` argument, a value outside the int range, `Long.MIN_VALUE`,
a return, an `add-long` and a `cmp-long` operand, a static and an instance field
store, a `long-to-int` and a `neg-long` operand), six `long` static
initializers, and the controls that must NOT gain an `L` — an int at the `(I)`
overload, an int static, a `const-wide` at a double parameter, and double / float
bits under a `double-to-int` / `neg-double` / `neg-float`. It is part of this project and carries this project's licence.

`filled-null.dex` (md5 `3a21961b8a623693bad6a778f63c96be`) was written for dexllm#117
and assembled from the committed `filled-null.smali` with the smali 3.0.9 assembler
bundled in jadx 1.5.3 (`java -cp jadx-1.5.3-all.jar
com.android.tools.smali.smali.Main a filled-null.smali -o filled-null.dex`, OpenJDK
17.0.17). One method per `filled-new-array` element position: a `null` in an
`Object[]` (the issue's `HandlerDispatcherKt.asHandler` shape), a `null` first in a
`String[]`, a `null` in an `int[][]`, the `int[]` control whose `0` stays `0`, a
nonzero int in an `Object[]` that must stay an int, and one `const/4 v0, 0` read by
both an `int[]` and an `Object[]`; dexllm#97 added `rangeNulls`, a
`filled-new-array/range {v0 .. v2}` whose middle register is a string and whose
ends are nulls, plus `rangeOne` (a range of one, which the two-bounds form
duplicated) and `rangeTwo` (a range of two, the one width it got right). No committed fixture carried a null element before it. It is part of this project and carries this project's licence.

`init-alias.dex` (md5 `b4ab7fb7064847bf8534c2131a8ece78`) was written for dexllm#121
and assembled from the committed `init-alias.smali` with the smali 3.0.9 assembler
bundled in jadx 1.5.3 (`java -cp jadx-1.5.3-all.jar
com.android.tools.smali.smali.Main a init-alias.smali -o init-alias.dex`, OpenJDK
17.0.17). Each method takes a `move-object` copy of an uninitialized
`new-instance` before its `<init>`, in one of these shapes:
- the enum `$VALUES` shape (one copy into an array) and a copy only;
- d8's `/range` form, where the `<init>` runs on the copy;
- a copy of a copy;
- a receiver register that held an argument before it became the copy;
- a copy that survives as its own statement in a register later used as an int;
- a `/range` receiver that is later a String, is dead (an int elsewhere, also
  written then read), is read in another block, or is read only by an
  exception handler.

The refusals are also pinned as rendered: an alias passed as an argument, an
alias read in between, a plain `move`, the allocation landing in the `this`
register, and a cross-block `<init>`. There are two controls with no copy. It is
part of this project and carries this project's licence.

`two-tries.dex` (md5 `eda44a6701c47832c6b050f7eccc3d7d`) was written for dexllm#122 and assembled from the
committed `two-tries.smali` with the smali 3.0.9 assembler bundled in jadx 1.5.3
(`java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main a
two-tries.smali -o two-tries.dex`, OpenJDK 17.0.17). It has tries back to back
in four shapes: after a constructor, after a constant, with nothing between, and
three in a row. It also has a first try that ends in an `if`, plus a nested try
and a loop-header try, which must be left as they were. The rest are the
declaration-hoisting cases:
- a local read after its try, and one read in its catch;
- a catch def and a normal-path def that meet in one return;
- a catch that returns;
- four locals defined in both arms of an if;
- a catch variable written by a sibling handler.

It is part of this project and carries this project's licence.

`move-side-effect.dex` (md5 `1c92f43e076134210c049915ac777931`) was written for
dexllm#123 and assembled from the committed `move-side-effect.smali` the same
way. Each method puts a call folded into a move next to a side-effecting
statement: a constructor and a call before a static store, the control with
nothing between, a plain copy across a folded call, a copy whose source is
redefined first, a field read across a call that changes the field, a copy in a
loop, two one-block loops that redefine the copy's source after the use (one
with a call between, one without), and four definitions made before or inside a
loop: a call, a field read the loop changes, a plain copy, and a definition that
re-runs on the way round; plus a loop body ending in a `goto` and a call whose
result the loop reads through an add; and a static field read before a store to
the field (straight-line and around a loop), across a call and across an array
store, and inside an expression of constants (`G + 1`, `A.length`); and a folded call read inside a try.

It is part of this project and carries this project's licence.

`nested-side-effect.dex` (md5 `529b624cfdf1d0ef88779398aa248b62`) was written
for dexllm#124 and assembled from the committed `nested-side-effect.smali` the
same way. Each method is what javac + d8 emit for the Java in its comment: a call
nested in a cast, a `.length`, a condition, a field store's value or an
assignment's rhs, moved into a loop, past a call, into a try or past a static
read; one call whose value an instruction reads twice (as two arguments, as
`x * x`, as an array index and value, as a field's object and value, and in a
condition); an array read before a `fill-array-data` that writes the array;
and the control, a nested call read once that still folds.

It is part of this project and carries this project's licence.

`branch-call.dex` (md5 `030a15b0032ea009b313c33beb3368f4`) was written for dexllm#126 and assembled from
the committed `branch-call.smali` the same way. Each method makes a call before
a block that some run skips: an `if`, a throw guard, an early return, an
infinite loop and a loop left only by an exception; and two controls whose use
runs on every path, a diamond and a loop with an exit edge.

It is part of this project and carries this project's licence.

`arg-order.dex` (md5 `39d41bd5befbb00396a48aa934f973ad`) was written for dexllm#125 and assembled from the
committed `arg-order.smali` and `arg-order-v.smali` together (`... a
arg-order.smali arg-order-v.smali -o arg-order.dex`). Each method puts a memory
read and a call in an order Java's left-to-right operand evaluation would
reverse: static, instance and array reads before a call, two calls swapped,
binary operands, an array store, a receiver read after the call, a call past a
read; and the final-field exemption with its exceptions (a final written by
another method of its class, a static final of another class with a
`<clinit>`, a final read inside its own `<init>`), a copy chain, and controls.

It is part of this project and carries this project's licence.

`fill-array.dex` (md5 `095ef21f18a10ef755e0c4b18ff472be`) was written for dexllm#93 and assembled from the
committed `fill-array.smali` the same way. Each method fills an array from a
`fill-array-data` payload: `float[]`, `double[]` and `long[]`, `int[]` and
`char[]` controls, a high `char`, `boolean[]`, an `Object` target, a type that
disagrees with the payload width, an `int[]` parameter whose register is later
reused, a branch merge with one fill per branch, and a fill after a merge of
two array types (in both branch orders).

It is part of this project and carries this project's licence.

`member-classes.dex` (dexllm#127) is authored the same way, from
`member-classes.java`. It carries one class per member-class spelling rule: a
static member and a member of a member (`Outer$Nested$Deep`), an inner member, an
anonymous class at top level and inside a member, a LOCAL class (which carries
`EnclosingMethod`, not `EnclosingClass`), a top-level class whose name merely
contains `$` (`Weird$Name`, no InnerClass annotation), a field and a class header
naming member types, and references to framework members (`Map.Entry`,
`Thread.State`) that only the SDK catalog proves. The class is `public`, so the
source is copied to `Outer.java` first. `member-classes-sdkname.java` adds a
top-level class DECLARED as `android.view.View$OnClickListener` — an SDK member
name, but with no annotations — so the dex's copy, not the SDK, decides:

```
cp member-classes.java Outer.java
cp member-classes-sdkname.java 'View$OnClickListener.java'
javac -source 8 -target 8 -d cls Outer.java 'View$OnClickListener.java'   # javac 17.0.17
d8 --release --min-api 26 --output out cls/mc/*.class cls/android/view/*.class  # D8 8.10.9-dev, build-tools 36.0.0
```

`deep-members.dex` (dexllm#128) is authored from `deep-members.java`: a chain of
66 static member classes, two levels past `decompile_class`'s nesting depth
limit of 64. Names are one or two characters so the deepest class file name stays
under 255 bytes:

```
cp deep-members.java Chain.java
javac -source 8 -target 8 -d cls Chain.java                          # javac 17.0.17
d8 --release --min-api 26 --output out cls/dm/*.class                # D8 8.10.9-dev, build-tools 36.0.0
```

`nested-kinds.dex` (dexllm#128) is assembled from the smali files in
`nested-kinds/`, because javac cannot write a member named like a class enclosing
it. It carries one member per header kind — an interface, an enum, an annotation
type, a private, a protected (whose class_def says public) and an abstract class —
two members named `K` (inside `K` and inside `K$P`) that must not be nested, and
two siblings that each declare a member `Z`. Byte-reproducible (rebuilt twice,
identical md5):

```
java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main \
     a nested-kinds -o nested-kinds.dex                 # smali 3.0.9, OpenJDK 21
```

`anon-classes.dex` (dexllm#129) is authored from `anon-classes.java`: anonymous
classes that are written at their construction site (capturing the outer instance,
a parameter, a static method's parameter, a wide value; superclass constructor
arguments; a framework superclass; a construction used as a statement; one inside
another) and ones that must be left by name (the body's parameter shadows the
captured name, a field initializer, a local-class base, a call folded into a
captured argument, a member class inside the body, an enum constant body, and an
anonymous class inside a member — whose `$` spelling dexllm#127 pins):

```
cp anon-classes.java Anon.java
javac -source 8 -target 8 -d cls Anon.java                            # javac 17.0.17
d8 --release --min-api 26 --output out cls/ac/*.class                 # D8 8.10.9-dev, build-tools 36.0.0
```

`anon-sites.dex` (dexllm#129) is assembled from the smali files in `anon-sites/`,
for the shapes Java cannot write, or that javac writes only alongside another
reason to refuse (so the guard for each rule needs its own case): two
construction sites; a field of its own or of its base named like the capture; a
captured-field write, a read through another object, a non-final captured field;
constructors that run an initializer, call a non-super `<init>`, call super
twice or on another object, store one parameter twice, pass parameters in
reverse order, return before super, or come in pairs; an enum flag, a local-class
base, a self-enclosing class, a non-decompiling body; a catch variable or a body
local shadowing the capture; a loop-merged parameter; a site using the class's
own field or method, `instanceof`, or a field of its type; and controls (one
site, two inlined levels, an inherited method through the class, a String
argument cast to the superclass's `Object`):

```
java -cp jadx-1.5.3-all.jar com.android.tools.smali.smali.Main \
     a anon-sites -o anon-sites.dex                     # smali 3.0.9, OpenJDK 21
```


`catch-types.dex` (md5 `da1ff61929edd86baee2a64f58635814`) was written for dexllm#130 and
assembled from the committed `catch-types.smali` with the smali 3.0.9 assembler
bundled in jadx 1.5.3 (`java -cp jadx-1.5.3-all.jar
com.android.tools.smali.smali.Main a catch-types.smali -o catch-types.dex`,
OpenJDK 17.0.17). The methods write the catch register with a type that is not
the handler's; all but the two controls render a wrong catch type on the pre-fix
build:
- a read catch variable whose register is last written as a `Field`
  (`AppCompatTextViewAutoSizeHelper.getTextViewField`, register for register);
- an unread catch variable whose register is last written as a `String`;
- two controls that rendered right already: an unread catch variable whose
  other write is a `Class` constant, and a catch-all;
- two handlers of different types that write one register and merge, alone, after
  a null, and after a null in a register that also holds an unrelated value;
- an unread catch variable whose register is last written as an `int` (the AST
  rendered `catch (int v0)`);
- a `String` and a nonzero `int` def merged with a handler in one split version,
  which must keep their own type (the handler type wins only over null).

It is part of this project and carries this project's licence.

`multi-catch.dex` (md5 `9da357faab20596bfa2ed9aef26c98c8`) was written for dexllm#132 and
assembled from the committed `multi-catch.smali` the same way. Every method
has a handler block that several catch types share (or a control that does
not): three types, the order reversed, no move-exception, a catch-all among
them, one type, two handlers, the variable escaping, two try ranges, a handler
opening with a test (split by `SplitIfNodes`), a bare-`goto` handler (alone,
into another handler's block, into a catch-all's), the catch variable written
in the handler (unsplit and split), a null merged with it, `Throwable` named
explicitly, a primitive type, and two shared handlers on one register. On the
pre-fix build each shared handler's clause names only its last type.

`catch-copy.dex` (md5 `8361a81901c24dd8fa7cf5be7a5ad0bc`) was written for dexllm#133 and
assembled from the committed `catch-copy.smali` the same way. Each method copies
a catch variable into another register (or refuses to be such a copy): the
issue's copy-out-and-back, a null merged with the copy (twice), copies around a
loop (four), and the refusals — two different handler types (twice), a String
constant, a call result, a parameter (one and two hops deep), a null-only copy,
the parameter register as the destination, a plain `move` and a nonzero int (the
last two crafted; ART's runtime verifier rejects them). On the pre-fix build the
copy in `stale`, `loopStale`, `nullStale` and `loopBack` names the type its
register holds elsewhere.

It is part of this project and carries this project's licence.

`nested-handlers.dex` (md5 `18185d9678a80438a3c476455c879880`) was written for dexllm#137
and assembled from the committed `nested-handlers.smali` the same way. Each method
has a catch handler whose own block is covered by a try (or is a control that
must stay as it was): the inner catch of a `synchronized` body, an inner
try/catch inside an outer one, a nested handler with no move-exception, two
variable-less handlers of one try (the first opening with an `if`, which
`SplitIfNodes` splits), two tries sharing a handler with only one of
them inside the enclosing try, and the two controls DAD's skip exists for -- the
`$SwitchMap` chain whose handler is the next try's first block, and a catch-all
that covers itself. On the pre-fix build every nested handler is dropped from
the text, and a variable-less clause names another handler's type (both of
`twoUnbound`'s read `IllegalStateException`).

It is part of this project and carries this project's licence.

`continue-loop.dex` (md5 `b4ea5ddb86861710a1b9603ce685b5f7`) was written for
dexllm#138 and assembled from the committed `continue-loop.smali` the same way.
Each method is a loop with a back edge that is not its closing test, or a switch
case whose end the `break` rule must judge (or a control that must stay as it
was): the issue's several-latch loop, a back edge out of an if with real join
code (endless and pretest), a switch at the end of the body, an inner loop
sharing its test with the outer header (pretest and do-while), a try at the end
of the body and one with join code after it, a `continue` in one arm of a case's
if and one before a switch, a latch test with no exit, two loops whose back edge
runs through a catch handler (left to DAD), a case ending in `continue`, `throw`,
a try, a loop, an if with one returning arm, a loop with no exit, and an if one
of whose arms falls into the next case (both ways round, and from a loop in
the case), plus a genuine
do-while. On the pre-fix build the several-latch loop is a do-while that
reads its first `continue` as `break` and drops `add(v0)`.

`continue-loop-java.dex` (md5 `8d312d81c8a7efc6f6692a10e29f960b`) is
`continue-loop-java.java` compiled with `javac 17.0.17 --release 8` and
`d8 --release --min-api 26` (D8 8.10.9-dev, build-tools 36.0.0): javac's
two-switch String switch inside a for-each loop, whose second switch's join is a
node already written when the switch is.

Both are part of this project and carry this project's licence.

`handler-loop.dex` (md5 `11aadb4aa5747e33419bcd0b35bc0a52`) was written for
dexllm#134 and assembled from the committed `handler-loop.smali` the same way.
Each method runs a loop that only a catch handler reaches, or a catch that
returns to a loop's header: a do-while, a pretest loop followed by a rethrow
(kotlin's `ReentrantReadWriteLock.write` finally), a handler loop with a second
back edge, and a catch whose end is a `continue`, plus three controls, a loop
after the try whose header the handler's tail also reaches, an `&&` test only
the handler reaches and one it shares with the normal path. On the
pre-fix build the handler loops vanish and the catch falls into the code after
the try.

It is part of this project and carries this project's licence.

`latch-polarity.dex` (md5 `13d0ac2b18f16825b3be7ffda148a21b`) was written for
dexllm#140 and assembled from the committed `latch-polarity.smali` the same way.
Each method is a do-while whose latch test leaves the loop on its TRUE branch --
an `if-eq`, an `if-eqz`, the XmlPullParser `||` idiom, and a try at the loop
header -- plus an `if-ne` control that re-enters on it. On the pre-fix build
every one but the control prints its `} while (cond)` inverted.

It is part of this project and carries this project's licence.

`labeled-jumps.dex` (md5 `accdb3f61453d0caaf596b5fe2111ecc`) was written for
dexllm#139 and dexllm#141 and assembled from the committed `labeled-jumps.smali`
the same way (`--api 26`). Each method has a loop jump inside a `packed-switch`,
which d8 does not produce from a small Java switch: `issue()` is the dexllm#139
issue body verbatim (a case's `if` leaves the loop), `pretest()` the same in a
pretest loop, `pretestGoto()` a case whose last statement leaves the loop,
`switchOuterContinue()` a case that returns to an OUTER loop's header,
`doSwitch()` the issue shape in a do-while (its label is on `do`), and
`noLoop()` a switch with no loop as the control.

`labeled-jumps-java.dex` (md5 `5932f8e55e9b49991144a831f723cf5a`) is
`labeled-jumps-java.java` compiled with `javac 17.0.17 -source 8 -target 8` and
`d8 --release --min-api 26` (D8 8.10.9-dev, build-tools 36.0.0): Java's
`continue outer;` from an inner loop, from a switch in the inner loop and two
levels out, plus controls that need no label.

`labeled-jumps-debug.dex` (md5 `d61c2317f91d2816e3cd07f878ea5ab9`) is
`labeled-jumps-debug.java` built the same way but with `d8 --debug`. Its one
method, `swapOuterHead()`, was delta-reduced from an adversarial fuzz case: a
backward true branch to an OUTER loop's header beside a false-branch follow,
which must stay `continue loop0;`. Under `--release` d8 lays the method out
differently and the shape is gone, which is why it is a dex of its own. The
reduction stopped at a body that still carries unrelated nesting; smaller
bodies lose the shape.

All three are part of this project and carry this project's licence.

---

`regions.dex` (md5 `5747664829abc4fd2829222a86ed8ca7`) was written for
dexllm#99, #114, #116 and #142-#146 and assembled from `regions.smali` with smali
(the copy bundled in jadx 1.5.3), API level 26. Fifty-one methods, each a
control-flow shape one walk over the graph cannot nest: a `case` reached from
inside the previous one, a handler that is (or loops back into) a loop, code
two handlers or a handler and a branch share, statements on the wrong side of
a try range's end, an exception a second handler keeps, a value a handler sees
from before the instruction that threw (`handlerSeesOld`, `handlerSeesEach`), a
handler list with a clause that can never run (`deadClauses`), a try whose
handler goes back to it from the method's first instruction (`retryAtEntry`), a
handler its own range covers (`handlerOfItself`), one whose Errors another
clause gets first (`ownErrorsElsewhere`), a test that decides nothing but
whose call must still run (`testForItsCall`), a try that throws nothing, whose
handler and the code it goes back to follow each other in a circle
(`handlerNeverRuns`), clauses whose order shows (`clausePast`,
`emptyClauseFirst`), a value a loop leaves (`valueOfLoop`) and a `try` inside
another whose clause raises nothing (`quietInner`). Seven are lists of handlers: a block that falls into its own handler (`handlerIsNext`,
`emptyHandlerIsNext`), a catch-all that only goes to a typed handler
(`catchAllIntoTyped`), one handler twice in a list or in two lists of different
types (`handlerTwiceInAList`, `handlerOfTwoTypes`, `bareHandlerOfTwoTypes`,
`handlerOfOneAndTwo`, `throwableAndAll`) and a handler that is its own, second in
its list (`ownHandlerSecond`). In the last five, a try no code comes to names the
handler of a live one (`deadTryThenAll`, `deadTryThenTyped`), one register holds the
exceptions of two clauses, one inside the other (`keptAcrossClauses`,
`keptAcrossMultiCatch`), and a call is made before a write that only its handler
reads (`throwsBeforeTheWrite`). `clauseLoopsInItself` has a clause that belongs in
the handler it goes back into, and in `caseIsTheHandler` a `case` goes to the
handler. `twoEntries` and `caughtNowhere` are irreducible -- a loop entered at two
places -- and have no structured form; they pin that such a body keeps the plan
it had, and is marked.

Every method is made only of `R.m(n)` / `R.f = n` marks and `R.t()` / `R.n()`
decisions; the store is the mark no handler in the file can see throw.
`tests/test_regions.py` runs the smali and the rendered Java on the same inputs
and compares the marks and the outcome. `LR;` is not in the dex: it is the
vocabulary, not code under test.

The fixture is part of this project and carries this project's licence.

`long-methods.dex` (md5 `dddab7d65fac6a120458cafd2abcfe48`) is assembled the same
way from what `python long-methods.py` prints: 1,500 `if`s, and 1,500 `try`s, one
after another, and 600 `try`s of different types that share one long handler
(`shared`). Read by the same tests.

`layouts.dex` (md5 `90ab52a1657f513c15f0ee55ff15c51e`) is `layouts.smali`, assembled the same
way: a test folded from two, a `try` below the test it does not cover, dx's
synchronized getter, and values that cannot throw written inside the `try` that uses
them (`intoTry`, `stringIntoTry`). DAD's layout fits each, so each must keep it. Six
more each pin one rule: a division nothing reads, in a try that sees it throw
(`quotientUnread`), a `throw` inside the range of its own handler
(`throwsToItself`), a loop whose test no code comes to (`neverAgain`), a clause
that goes on in the handler it is in (`clauseGoesOn`), a handler nothing comes to
(`loopRaisesNothing`) and one whose block has an array and a `switch`, copied per
caught type (`handlerInATail`; the test moves its address into the instruction
before it). Read by the same tests.

---

`param-copies.dex` (md5 `eddd8f16071158478a220ffde3ce0c66`) is `param-copies.smali`,
assembled with `smali a -a 26`: parameters swapped or kept through a copy, in a
branch, a loop and a handler, one copied through a cast, one never written again
(which needs no copy), a string loaded in a `try` and used on both sides of its
end, and an exception its handler keeps in the parameter's register. Read by `tests/test_param_copies.py`.

`throw-in-try.dex` (md5 `6b110414eb0b2d5d7ada5f7412e4e757`) is `throw-in-try.java`
(copied to `ThrowInTry.java`) compiled with `javac --release 8 -g:none` and
`d8 --release --min-api 26` (build-tools 36.0.0). Each method puts one expression
that throws without being a call in a try and uses the value after it (`unused`
never does); `before` computes it ahead of the try, `unseen` has a clause that
cannot see it, `foreign` one for another package's `Error`, which a class
initializer can throw, `shared` casts a value it uses both ahead of the try and in
it, and `own` reads a field of `this`, which throws nothing. `castFirst`, `divFirst`
and `divSecond` put a call next to a cast or a division, and `last` makes one in a
loop whose last value it returns: none may change places. `divTwice` keeps a
quotient as a statement, with a call ahead of it.
Read by `tests/test_throw_in_try.py`.

`synchronized-in-try.dex` (md5 `cdafe1babbb6389c5988f224d07a8603`) is
`synchronized-in-try.java` (copied to `SynchronizedInTry.java`), compiled the same
way: monitors one inside another, in a try whose clause sees what is thrown there.
`throwing-opcodes.dex` (md5 `2f88b5ab5f050243095b882f9e8a2d54`) is
`throwing-opcodes.smali`, assembled with `smali a -a 26`: one method per opcode
slicer's table says can throw, alone in a try. The invokes, the `-quick` opcodes
and the four neither emitter writes (`monitor-enter`/`-exit`, `const-method-handle`,
`const-method-type`) are left out. Read by `tests/test_throw_in_try.py`.

`bool-int.dex` (md5 `fd7d1112c035838b89f0ad334b2d7843`), `cmp-value.dex` (md5
`63f12c00d1b6223a7de5e21798263269`) and `register-reuse.dex` (md5
`21d411019a06e1bb90ba9eb106fd6901`) are the `.smali` files of the same
names, assembled with `smali a -a 26`. The first puts a boolean at every position
that takes a number and the reverse; the second reads `cmp-*` results as numbers;
the third writes a register a parameter or another variable had, reads it through
copies, or never reads it. Read by `tests/test_boolean_ints.py`,
`tests/test_compare_values.py` and `tests/test_register_reuse.py`.

`typing-edges.dex` (md5 `0b75c2dcf9f0b9b9aa148df51acda1a2`) is
`typing-edges.smali`, assembled the same way: bodies whose types the bytecode
barely states -- a boolean and a number in one position, a register reused at
another type (`this` and parameters among them), arrays of arrays, a variable
that only ever holds null, classes nobody declares
(`LUnk1;`, `LUnk2;`, `LUnkEx;`, and the helpers of `LEdges;` itself). Read by
`tests/test_typing_edges.py`, which also compares the conversions in the text of
these five dexes with the ones in the AST.

`class-cycle.dex` (md5 `64134e5d5b76df5cd1f9ad3bede18131`) is `class-cycle.smali` with
`class-cycle-b.smali`: two classes that extend one another, which the verifier
accepts. Read by `tests/test_typing_edges.py`.

`class-orphan.dex` (md5 `e46ea470a89abac60d20072f5d04053d`) is `class-orphan.smali`:
a class whose superclass the dex does not declare. Read by `tests/test_typing_edges.py`.

`reference-join.dex` (md5 `6dfdd72b9b7d3389fec80e4655d15d99`) is
`reference-join.java` compiled with `javac --release 8 -g:none` and
`d8 --release --min-api 26` (build-tools 36.0.0). Each method lets values of
different classes, of the app or of the platform, meet in one variable. Read by
`tests/test_reference_join.py`.

The fixture is part of this project and carries this project's licence.
