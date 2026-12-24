# CLAUDE.md — DexKit pybind11 wrapper

Project: C++ DexKit Core + pybind11 wrapper (`dexllm`) with an embedded DAD-aligned Java decompiler. Develop in C++ (mostly `vendor/dexkit_core/Core/dexkit/dex_item.cpp`), test via Python.

## Development policy — DAD as reference, correctness first (relaxed 2026-07-04)

Decompiler implementation lives in `native/dad_cpp/`. It was **built** as a faithful 1:1 C++ port of androguard's DAD, and most of it still is — the port is the foundation and the `// DAD: <file.py>:<lineno> <concept>` anchors on ported code are kept for traceability. Reference source: a local androguard checkout's `androguard/decompiler/` directory — set `$DAD_REF` to point at it (defaults to `$HOME/androguard/androguard/decompiler`; override per-machine with `export DAD_REF=...`).

**DAD 1:1 fidelity is NO LONGER a hard constraint (user decision, 2026-07-04).** DAD is a weak-in-places reference (its `GroupVariables` last-write typing, its lack of a real type-inference / SSA pass), and the project already carries many **beyond-DAD** production divergences for correctness (the type-inference cascade/mirror/use-bound passes, return-literals, catch-clamp, `this`-materialise, void-invoke IR fix, …). New work now **optimizes for output correctness / quality (jadx-level), free to diverge from DAD** where DAD is wrong or absent — including replacing/superseding ported dataflow (e.g. splitting the genuine `has_ref && has_prim` merges that DAD's `GroupVariables` conflates, which a jadx-style SSA split resolves). A new function no longer requires a `// DAD:` analogue; a beyond-DAD one should say so in its comment.

**What actually protects quality now (these are the REAL gates, DAD-fidelity was never one of them):**
- **a/b snapshot 0-regression** over the whole corpus (bundled + obfuscated), measured OFF vs ON with the SAME script (never reuse another run's baseline).
- **determinism** — multi-process byte-identical output.
- **repeated 0-crash / 0-hang sweeps** (a non-deterministic hang can pass a single run — cf. the historical ShortCircuitStruct hang).
- **≥2 independent adversarial reviewers** (the mandatory review gate) + the HACK self-check (root-cause at the IR/dataflow layer, not Writer output masking).

**The 28 parity suites are now REGRESSION tests, not a blocker.** They verify the still-ported modules match DAD (useful — a large surface is unchanged), but a deliberate beyond-DAD divergence that changes a ported module's output is allowed: update or split the affected parity assertion (the `*DADFaithful` dual-track pattern) rather than treating a parity failure as a hard stop. Do not casually break parity — it's a valuable regression signal — but correctness wins when they conflict.

A `PreToolUse` hook injects a DAD reminder when editing `vendor/dexkit_core/Core/**` or `native/binding/**` C++ sources; treat it as context, not a mandate.

### Port status — `native/dad_cpp/` (COMPLETE — end-to-end pipeline working)

All 12 DAD modules ported. `dk.decompile_method(descriptor)` returns DAD-quality Java text on real APKs. 28 parity suites pass (25 DAD-module + 1 verifier regression/fuzz + 1 return-literal beyond-DAD + 1 MUTF-8 decoder differential-vs-ART; ~790+ cumulative checks), 0 regressions. `ctest` reports **29** — the 29th is `thread_pool_selfdestruct_test`, a concurrency regression (dexllm#50), not a parity suite.

| C++ Module | DAD source | Status |
|---|---|---|
| util         | util.py (250 lines)          | **ported** — 8/10 (build_path + common_dom unblocked, in graph.cpp; merge_inner + create_png skipped). + `ParseParamsType` non-DAD helper for Writer multi-arg signature emission. Parity 17/17. |
| node         | node.py (166 lines)          | **ported** — LoopType/NodeType/Node/Interval (Interval::ComputeEnd implemented in graph.cpp). MakeProperties metaclass folded into explicit setters. Parity 35/35. |
| basic_blocks | basic_blocks.py (369 lines)  | **fully ported** — 11/11 classes + `build_node_from_block`. CondBlock::visit_cond, Condition::visit, Condition::Operand::visit_cond all wired. CondBlockOperand / ConditionOperand adapters added so DAD short-circuit pattern works in C++. Parity 52/52. |
| graph        | graph.py (560 lines)         | **fully ported** — Graph + GenInvokeRetName + Simplify + DomLt + SplitIfNodes + bfs/make_node folded into `Construct(MethodSnapshot)`. `Graph::MakeNode<T>` adds node-ownership for synthesised blocks. `UpdateAttributeWith` hoisted to NodeBase virtual. Parity 43/43. |
| instruction  | instruction.py (1397 lines)  | **fully ported** — 41/41 classes + CONDS + per-class `Accept(Visitor&)` (37 overrides). Cumulative parity 275/275 across 8 chunks. |
| opcode_ins   | opcode_ins.py (2023 lines)   | **fully ported** — 229 handlers + `kInstructionSet` 256-entry dispatch via `OpcodeKind` enum. C++ note: handler signatures differ per opcode, so the table maps to enum (not function pointers) and `DispatchInstruction` switches on the enum. Cumulative parity 220+43 across chunks A-F. |
| dataflow     | dataflow.py (500 lines)      | **fully ported** — 12/12. Also unlocked util's BuildPath + CommonDom. Parity 23/23. |
| control_flow | control_flow.py (442 lines)  | **fully ported** — 14/14 (intervals, derived_sequence, mark_loop, loop_type, loop_follow, loop_struct, if_struct, switch_struct, short_circuit_struct, while_block_struct, catch_struct, identify_structures, update_dom). TryBlock.try_follow added as scalar field (DAD overrides Node.follow dict, we keep both). Parity 13/13. |
| dast         | dast.py (766 lines)          | **fully ported** — `JSONWriter` ([dast.cpp](native/dad_cpp/dast.cpp)/[dast.h](native/dad_cpp/include/dast.h)) emits the full DAD nested-list AST. `decompile_method_ast(desc) → dict` returns `{class_descriptor, name, proto, return_type, param_types, access_flags, source, found, ast}` (four of those keys were `cls_name` / `ret_type` / `params_type` / `access` until dexllm#69) where `ast` is the complete `get_ast()` dict `{triple, flags, ret, params, comments, body}` with all 50+ node types (Literal/BinaryInfix/MethodInvocation/IfStatement/SwitchStatement/TryStatement/...). `AstValue` JSON tree models DAD's nested lists/tuples; the binding converts it to native py objects (MUTF-8→UTF-8 decoded). `DvMethod::ProcessAst()` runs the same pipeline as `Process()` (graph build refactored into shared `BuildProcessedGraph()`) then emits via `JSONWriter` instead of `Writer`. e2e parity vs androguard DAD `dv.process(doAST=True)`: **90-95%** (residual = the same deferred IR-level buckets that limit the Writer text path — var-naming suffix, type inference, loop structuring — confirmed shared via `/tmp/dast_parity.py`, not dast-specific). C++ smoke test: `dast_parity_test.cpp` (25th parity suite). Known port-side approximation: float/double literals use `std::to_chars` shortest-round-trip + `.0` normalization to approximate Python's `str(float)`; exotic float reprs may diverge (rare — float/double constants are uncommon). |
| writer       | writer.py (782 lines)        | **fully ported** — Visitor-based with all 47 visit_X methods (DAD writer.py 1:1). DAD-faithful Java output including `if (cond) { } else { }`, `try { } catch (T _) { }`, `switch (x) { case N: ... }`, compound assigns (`x += 1`), inplace-if-possible patterns. |
| decompile    | decompile.py (627 lines)     | **ported (DvMethod + DvClass)** — full pipeline driver: Construct → BuildDefUse → SplitVariables → DCE → RegisterPropagation → PlaceDeclarations → SplitIfNodes → Simplify → IdentifyStructures → Writer. External method refs (no code in this dex) detected via empty access flags, return `""`. **DvClass.get_source ported** ([decompiler.cpp:151](native/dad_cpp/decompiler.cpp#L151)) — emits full Java class text (package + class header with access flags / extends / implements / interface keyword, field declarations with static-first/instance-second ordering and EncodedValue initializers, method bodies, closing brace). DvMachine still deferred — DexKit pybind11 handles APK-level enumeration. |
| decompiler   | decompiler.py (100 lines)    | **fully ported** — `Decompiler` facade with shared_mutex cache, exception-safe per-method decompilation, descriptor-string lookup via `IDexCodeSource::LocateMethod`. GIL released in pybind11 binding for true multi-thread decompile. |

### Snapshot ABI — `native/dad_cpp/include/method_snapshot.h` + `dex_code_source.h`

DexKit ↔ DAD boundary: `MethodSnapshotBuilder::Build(IDexCodeSource&, dex_id, method_idx) → unique_ptr<MethodSnapshot>`. Snapshot is immutable POD-ish DTO with:
- `MethodMeta` (cls/name/proto/access/lparams/triple)
- `RawIns[]` — pointer-stable, decoded `dex::Instruction` + pre-resolved `ConstRef` variant (String/Type/Method/Field) + pre-computed branch_target
- `RawBlock[]` — CFG (start_byte/end_byte/ins-span/childs/exception_handlers/payloads)
- `entry_block_id: optional<uint32_t>` — nullopt ⟺ `ins_storage` is empty: no CFG
  to build (native/abstract/external-ref, or a code item with no decodable
  instruction — `insns_size == 0`, or payloads only). NOT keyed on `blocks`, which
  a try-range leader makes non-empty even with zero instructions. A value is the
  id of the block that CONTAINS the first decodable instruction — NOT necessarily
  block 0, whose span is the lowest LEADER and can hold no instruction at all
  (dexllm#75). It PROMISES `blocks[value]` exists; `Construct` consumes it six
  times unguarded and THROWS if a producer ever breaks it (dexllm#73)
- `entry_not_at_offset_zero: bool` — the first decodable instruction is not at
  byte 0, i.e. the body starts with a payload and what is decompiled is a
  REINTERPRETATION of a method no VM can enter. Both emitters mark it
  (dexllm#75)

Builder runs in 7 stages: decode → leaders → exception table → block split → CFG edges → payload attach. Strings come from DexItem (process-lifetime); snapshot lives shorter than DexItem.

**Malformed-dex safety — a load-time structural verifier is the single gate** ([native/core_ext/dex_verifier.h](native/core_ext/include/dex_verifier.h) is THE safety contract). `dexkit::ext::VerifyDex(image, size, check_insns, header_off)` runs in `DexKitExt` before the core parses any dex, once per LOGICAL dex (a concatenated image is split and each slice verified); a reject throws with a byte-level reason and is surfaced by `dk.verify_report()` / `load_status()`. Rules that bind new work:

- It is a readable 1:1 port of AOSP ART `DexFileVerifier` (`// ART :NNNN` anchors; check every "ART does X" claim against the local checkout at `~/Project/aosp`). The one deliberate non-port is `VerifyInsns` (instruction-operand bounds), which `lenient=True` skips. Lenient also accepts a post-build string edit and reports it per dex in `art_deviations`; the strict verdict stays ART's.
- The decode path has a **"VerifyDex-validated input" precondition** — do not add scattered in-decode guards. Kept guards are the documented ones (API-boundary index checks, builder `SafeWidth`, the `MoveExpression` null-operand guard).
- A structure the gate does NOT walk (call_site contents, debug_info, the data-subsection END bound) is bounded **at the READER**. A change that starts reading one adds the bound in the same change and rewrites any comment that said "nothing reads this".
- An added check must never reject what ART accepts (a false reject refuses the whole dex). Measure it over the corpus, the committed fixtures, `art/test/dexdump`, `tools/dexter/testdata` and the ART fuzzer corpora.
- A crash on a `verify()`-valid dex is the defect class this exists to prevent; judge memory-safety probes by SUBPROCESS EXIT STATUS, never `try/except`.
- Deliberate divergences from ART are catalogued in [docs/aosp-oob-divergences.md](docs/aosp-oob-divergences.md).

`Writer::VisitNode` / `JSONWriter::visit_node` carry a recursion-depth guard (cap 2000 → `// DECOMPILE ERROR`), and several dataflow walks carry work budgets; these bite only on crafted input.


`safe.py` thread-isolation still guards *hangs* (not crashes); with the verifier crash-proofing the load+decode path, process isolation is no longer the planned crash-containment mechanism.

`DexItemCodeSource` (in `core_ext/`) wraps `dexkit::DexKit` — only file with both `dad_cpp/` and DexKit Core includes. `dad_cpp/` itself depends only on slicer headers, not DexKit internals.

This is a **hexagonal (ports & adapters)** boundary: `IDexCodeSource` is the port, `DexItemCodeSource` (prod) + `MockCodeSource` (test) are the adapters, and `dad_cpp/` is the domain core. Full map + role table in [docs/architecture.md](docs/architecture.md). The invariant — `dad_cpp/` must not `#include` DexKit / FlatBuffers / zip / core_ext — is enforced by [scripts/check_dad_boundary.sh](scripts/check_dad_boundary.sh) (run it after touching includes under `dad_cpp/`). Do **not** push hexagonal layering deeper into `dad_cpp/` internals: it would break the `// DAD:` 1:1 traceability and risk parity for no gain (pure transform pipeline, no internal I/O to isolate) — see the doc's rationale.

### Removed (no longer applicable)

- `data_provider.h` — old IDexDataProvider interface. Deleted. Replaced by `IDexCodeSource` + `MethodSnapshot`.
- `NullDataProvider` stub in `binding/module.cpp` — deleted.


### Deferred DAD quirks (bug-compatible IR, Writer may diverge for correct Java)

The IR layer is bug-for-bug faithful (parity tests fail on divergence). For Writer's Java emission we sometimes split into a DAD-faithful IR helper + a corrected Writer-side helper so output is usable.

- **`util.py:227 get_params_type`** — `descriptor.split(')')[0][1:].split()` whitespace-splits a no-whitespace string → single-element list for multi-arg methods. `GetParamsType()` replicates the quirk for parity-test compatibility, but **all production call sites use non-DAD `ParseParamsType`** (`BuildMethodRef` in instruction_dispatch.cpp, `MethodMeta::params_type` in method_snapshot_builder.cpp, Writer signature emission). DAD's `get_params_type` only works correctly because androguard's `get_descriptor()` returns space-separated args like `(LA; LB;)V`; our internal proto is spaceless, so the quirk would drop args.
- **`basic_blocks.py:152 CondBlock.neg`** calls `self.ins[-1].neg()`. `ConditionalExpression::Neg()` and `ConditionalZExpression::Neg()` are implemented in our port (flip via CONDS table). `CondBlock::neg` dispatches via virtual `IRForm::Neg` — and we added a `virtual void Neg() {}` default on `IRForm` because C++ can't duck-type the `ins[-1].neg()` call DAD does. Side effect: in DAD, calling `.neg()` on a non-Conditional IRForm raises `AttributeError`; in our port it's a silent no-op. The call path is gated by `CondBlock::neg`'s `ins.size()==1` guard, so no observable difference on real input.
- **`basic_blocks.py:244 LoopBlock.visit_cond`** calls `self.cond.visit_cond(visitor)`. In DAD this is a `ShortCircuitBlock` (CondBlock subclass) that delegates to `cond.visit()` → `visit_short_circuit_condition`. Our `LoopBlock::visit_cond` ([basic_blocks.cpp:357](native/dad_cpp/basic_blocks.cpp#L357)) dispatches: `cond->visit(visitor)` for composite Condition, `cond_block->visit_cond(visitor)` for the single-CondBlock form. Without this, `while ((a < b) && (c == 0))` short-circuit loops emit empty `while () {}`.
- **`basic_blocks.py:247 LoopBlock.update_attribute_with`** calls `self.cond.update_attribute_with(n_map)` but `Condition` has no `update_attribute_with`. Same AttributeError pattern as line 244. Not implemented in our `LoopBlock` until a use site appears.
- **`basic_blocks.py:119 SwitchBlock.copy_from`** does `self.switch = node.switch[:]` which only works if the switch payload is list-like. DAD assumes it is; the actual payload is the raw fill-data object. Our port replicates as pointer-copy (DAD's slice on a non-list raises).
- **`basic_blocks.py:154/162 CondBlock.neg / visit_cond`** raise `RuntimeWarning` if `len(ins) != 1`. `raise RuntimeWarning(...)` IS a real raise in Python (RuntimeWarning is an Exception subclass) — the warning filter only affects `warnings.warn()` calls, not `raise`. So DAD would propagate the exception and `DvMethod.process` would die. Our port returns silently — divergent on this edge case, but the `len(ins) != 1` invariant is satisfied on every real method in the test corpus (159k methods, 0 trigger), so behavior matches in practice. If a future input violates the invariant, we'll see different output (we produce something; DAD crashes).
- **`writer.cpp:687 EmitIf swap null guard`** — our `EmitIf` swap (DAD `writer.py:319-326`) wraps the `cond.num > cond.true.num` comparison in `cond->true_branch != nullptr`. DAD would `AttributeError` on `None.num`; we skip the swap. Same invariant-driven non-trigger as above — no real-corpus difference.
- **`decompile.py:107 DvMethod.__init__` crashes on ExternalMethod** — `method.get_access_flags()` doesn't exist on ExternalMethod (only EncodedMethod). DAD relies on caller (DvClass) to catch AttributeError. Our port detects this case via empty `meta.access` (DexKit's adapter returns 0 access for external refs) and returns empty source string — **observable behavior matches DAD's effective output** (external refs disappear from class decompilation).

When DAD upstream fixes these, update util.cpp + util.h comments + parity tests in lockstep. When we fix one ahead of DAD, follow the dual-track pattern: production gets the spec-correct function, a `*DADFaithful` sibling is retained, and parity tests assert both.


### Decompiler invariants (don't re-derive)

Each line is a rule that an earlier defect paid for. The full record of each (measurements, mutants, review findings) is in [docs/dev-history.md](docs/dev-history.md).

**Graph / structuring**
- `Graph::remove_node` erases the node's own `edges` / `reverse_edges` / catch edges (diverges from DAD; the stale entries were the ShortCircuitStruct hang). `WhileBlockStruct` then restores the wrapped header's forward edges **one-way** so the emit walk can follow the loop body. The max-iteration cap in `ShortCircuitStruct` stays as defence in depth.
- Batch / CI / automation code MUST decompile through `safe_decompile_*` ([safe.py](src/dexllm/safe.py)) — it guards hangs, not crashes.
- Where DAD branches on a `.type.is_*` data flag or reads a live `@property`, the port reads that flag / reproduces that value at the field every reader touches — not C++ RTTI, not a parallel accessor nobody calls (`LoopType`, `TryBlock.num`). Where DAD sets an attribute at lazy first-touch (`in_catch`), reproduce first-touch semantics.
- `Construct` builds only REACHABLE blocks, in DAD's bfs order (exception handlers before children; a conditional's children are `[fall-through, branch-target]`). The entry block is the one holding the first instruction, not block 0.
- `PlanRegions` ([region.h](native/dad_cpp/include/region.h)) decides the statement layout ONCE; the Writer and the AST only render its tree -- no flow decision goes into an emitter. The tree is checked (`CheckRegions`, `CheckScopes`) against the flow captured before structuring, and `Restructure` replaces it when it disagrees; an irreducible body has no such layout and keeps DAD's. A new `Region` kind or IR side effect goes into the checker in the same change.
- Never let a pointer-keyed container's iteration order reach the output; sort by post-order `num` (ties → name). Output must be byte-identical across processes and `PYTHONHASHSEED`s.

**Typing and constants**
- A Dalvik `const*` is untyped. Its rendering comes from its POSITION through the one shared projection `ConstantAt` ([instruction.h](native/dad_cpp/include/instruction.h)), read by both emitters. Do not add another copy of the rule.
- Types are decided in the dataflow layer (`SplitVariables`, `InferCascadeTypes` and friends in [dataflow.cpp](native/dad_cpp/dataflow.cpp)); the emitters only READ them. A use is a type source only together with a def-anchor proof; a partial re-type of a move-connected group is not a partial fix.
- The text Writer and the AST (`dast`) must agree. When they need the same rule, hoist ONE helper both call.

**RegisterPropagation** (see dexllm#121–#126 in the history before touching it)
- A definition is never propagated into itself; a side-effecting definition keeps its position relative to other side effects, memory reads, loops, branches and exception contexts; Java's operand order must equal the bytecode's order.

**Strings and identifiers**
- One MUTF-8 codec ([mutf8.h](native/dad_cpp/include/mutf8.h), ART-parity tested). Identifiers cross the Python boundary as an `ident_out` / `ident_in` pair; string CONTENT as a `surrogatepass` pair. Decode first, then escape. One literal escaper (`EscapeJavaString`).
- Decompiled text and `pc_map` lines are split on `\n` only — never `splitlines()`.

**Sessions and API**
- Multi-dex is first-wins by lowest dex_id. Searches return one row per descriptor; per-instruction site records are kept and marked `shadowed`.
- `access_flags` are the raw dex bits, and `None` when unknown (0 is a legal value). A class's member lists are what it DECLARES.
- One spelling per operation, record type, argument and attribute across raw binding / SDK port / adapter / MCP; `descriptor` is the word for a Dalvik descriptor, `signature` only for the dotted Java form. **No back-compat aliases.** These are locked by audits in `tests/test_sdk.py`, `tests/test_tools.py`, `tests/test_record_vocabulary.py` and `tests/test_stubs.py` (`.pyi` mirrors the runtime) — adding a binding means updating port, adapter, `.pyi` and docs together.
- dexllm reads the dex only. `AndroidManifest.xml` is out of scope (a separate tool's job).

**Vendored core** ([vendor/dexkit_core/UPSTREAM](vendor/dexkit_core/UPSTREAM))
- New dexllm code goes in `native/core_ext/`, not the vendored tree. A change inside `vendor/` needs a `dexllm` marker and an entry in [docs/dexkit-vendor-divergences.md](docs/dexkit-vendor-divergences.md); `tests/test_vendor_baseline.py` checks it. Census: 136 vendored files, 125 byte-identical to upstream, 11 modified, 0 added.

**Honest output**
- Refuse or MARK; never fabricate. Input the pipeline cannot render straight says so in the text and the AST alike (`// no instructions`, `// entry is not at offset 0`, `// control enters at a non-instruction offset`, `// control flow differs from the bytecode`, `/* invoke-custom */`, a `// = …` comment for an initializer with no Java expression form); an unresolvable operand renders nothing rather than a plausible value.
- Hostile text reaching a `//` comment goes through `CommentSafe` (no backslash survives; controls become `<U+XXXX>`). A string LITERAL keeps ART's exact UTF-16 code units; an IDENTIFIER is rendered readably — both are README claims.
- The D-3 `pc_map` is observed at emit and never changes the text or the AST tree.

**Hand-kept enumerations are checked against slicer's table**
- "Is this an invoke", the register-writing opcode set of `AnalyzeInvokes`, the smali emitter's formats and index kinds: each has a test deriving the truth set from `dex_instruction_list.h`. Handle a new opcode / format / index kind in every gate at once; a copied `switch` arm inherits none of the checks that made the original safe.
- Every `encoded_value` decoder (`DecodeEncodedValueText`, `ScanEncodedValueStrings`, slicer's `ParseEncodedValue`, `ParseCallSiteArg`) consumes exactly the bytes the gate consumes and bounds any index it subscripts. Share the helpers; do not add another reading of the rule.

**Boundaries and shared definitions**
- `dad_cpp/` includes no DexKit / FlatBuffers / zip / core_ext header ([scripts/check_dad_boundary.sh](scripts/check_dad_boundary.sh)). `dexkit_ext`'s DexKit include dir is PRIVATE and its public headers forward-declare DexKit types, so the compiler enforces the half the script cannot see. New port methods on `IDexCodeSource` get a conservative DEFAULT so the Mock and the parity suites are untouched.
- A rule or table two layers need has ONE definition, imported by both and guarded by object identity ([_callers.py](src/dexllm/_callers.py), [_argkinds.py](src/dexllm/_argkinds.py), [_xref.py](src/dexllm/_xref.py), [_open.py](src/dexllm/_open.py)). Data under `src/dexllm/data/` and `sdk_member_classes.inc` / `sdk_hierarchy.inc` are GENERATED by `scripts/gen_*.py` — never hand-edited.
- Lazy per-dex indexes in `DexKitExt` are one-shot builds that rely on the binding holding the GIL; a binding that releases the GIL must not reach one without adding a `std::once_flag`.
- A cache-init or pool failure must publish an outcome every waiter can read (never a silent permanent block), and `ThreadPool` must survive being destroyed on its own worker.

**Changing a released surface**
- Escalate to the user first when a change breaks a released name, type or value, or narrows a claim the README makes. Releases follow [docs/RELEASING.md](docs/RELEASING.md) and need the user's explicit word; ask before releasing a change that does not alter the wheel.

**Measuring a change**
- a/b OFF vs ON with the SAME script, both `.so` md5 asserted (the md5 in site-packages, after `pip install -e .`), each source in a subprocess judged by exit status. A corpus that cannot reach the mechanism proves only 0-regression: add a crafted or authored fixture that makes it fire.
- A change to method text also runs [scripts/javac_gate.py](scripts/javac_gate.py) `OFF.so ON.so` (dexllm#105): each changed method compiled ALONE against stubs of the app's classes, so a BROKE line is a method that compiled before. Justify each one. A whole-class javac run cannot see a wrong type fed by the app's own calls.
- Guards: build and run mutants (a build failure is not a kill); prefer committed fixtures under `tests/data/` (authored with javac + d8 or smali, source beside them) so they run in the corpus-less CI leg; a corpus fact must SKIP via `conftest.require_corpus_shape`, never fail, when `$DEXLLM_TEST_APK` narrows the corpus.
- Published counts name their predicate.

### Development history — `docs/dev-history.md`

Per-issue engineering records (what changed, why, a/b numbers, mutation matrices, review findings, residuals) live in [docs/dev-history.md](docs/dev-history.md), NOT in this file. It is over 1 MB: never read it whole. Search by issue number or symbol:

```bash
/usr/bin/grep -an 'dexllm#138' docs/dev-history.md      # then Read that line range
```

Before changing a subsystem, search the history for it — most have recorded residuals and rejected alternatives. When a change ships, APPEND its record to `docs/dev-history.md`; add a line to this file only when the change creates a rule that binds future work.

### API reference

The public surface is documented in [docs/api.md](docs/api.md) (raw binding), [docs/sdk.md](docs/sdk.md) (typed ports & adapters, `dexllm.sdk`), [docs/usage.md](docs/usage.md) and [docs/architecture.md](docs/architecture.md); the type-inference design in [docs/type-inference-design.md](docs/type-inference-design.md). `DexKit(path)` identifies input by content (PK / `dex\n` magic), accepts a list of sources and bytes, and `lenient=True` / `mode="runtime"` are documented there.

### Skills

`dexkit-build` is the production rebuild loop (ninja + pip install). Use `/dexkit-build` after any C++ change.

`.claude/skills/dexkit-{diff,decompile,sweep,trace,bench}/SKILL.md` are all active and aligned with the current `dad_cpp/` pipeline:

- `/dexkit-decompile <desc> [from <apk>]` — single method or whole class via the DAD pipeline
- `/dexkit-diff <desc> [from <apk>]` — side-by-side parity diff vs androguard DAD (with guidance on DAD-bug vs port-bug attribution)
- `/dexkit-sweep` — full-corpus regression (0-crash gate, ~16k m/s)
- `/dexkit-trace` — bisect crashes/hangs to method + capture stack trace
- `/dexkit-bench` — head-to-head perf benchmark with indent-normalized match rate

Bench output match rate normalization (`norm()` in the skill) strips leading whitespace per line — DAD emits class-context indent that DexKit's standalone-method output omits; without normalization match rate would read as 0%.

### Removed in 2026-05-26 audit — DO NOT REINTRODUCE

- **L6 entire decompiler subsystem** (~6033 lines) — Structurer class, ExprNode/IrStmt hierarchies, BuildCFG, CollectLeaders, BuildDomTree, BuildSsa, BuildStructuredIr, EmitStructured, RenderInstructionAsJava, etc. Not DAD-aligned, replaced by `dad_cpp/`.
- **Legacy expr-tree pipeline** (Phase 2a/2b/3/4/5/6/8e) — ~2450 lines.
- **`L6_NO_EXPR_TREE` / `L6_LEGACY_MODE` / `L6_SSA_MODE` / `L6_NO_POSTPASS` / `L6_SSA`** env flag gating.
- **Text-regex post-passes**: `PostInlineSingleUse`, `PostInlineShortExitTargets`, `PostStructureForwardGotos`, `PostEliminateDeadWrites`, `PostCollapseEmptyBlocks`, `PostSuppressUnusedLabels`, `PostSSARename`, `PostSuppressOrphanGotos` (Phase 22).

Structural defects must be fixed at the IR level (mirroring DAD's `control_flow.py` and `dataflow.py`), never via output text rewriting.

## Behavioral guidelines

Adopted from [karpathy-guidelines](.claude/skills/karpathy-guidelines/SKILL.md). Apply on every non-trivial task.

### 1. Think before coding
Surface assumptions. If multiple interpretations exist, present them — don't pick silently. If a simpler approach exists, say so. If unclear, ask.

### 2. Simplicity first
Minimum code that solves the problem. No abstractions for single-use code, no error handling for impossible scenarios, no speculative flexibility. If 200 lines could be 50, rewrite.

### 3. Surgical changes
Touch only what the task requires. Don't refactor adjacent code, don't reformat, don't delete unrelated dead code. Every changed line should trace to the user's request.

### 4. Goal-driven execution
State a brief plan with verification steps. For decompiler work, verification is **always** a sweep delta: counts before vs after the patch.

### 5. Don't silently break a documented principle — ask first
Before making a change that would **break, contradict, or weaken a principle or claim the README (or core docs) asserts** — e.g. "emits the exact UTF-16 code units ART builds in `mirror::String`", "1:1 DAD-faithful", "0-crash on malformed dex", "byte-identical to androguard", the perf headline numbers — **STOP and ask the user**, even if the change looks like a strict improvement. Name the specific claim and the conflict. A local usability/quality win is not worth quietly invalidating a headline property the project markets. (Origin: a C1/DEL-escaping "fix" diverged from the ART-code-unit claim and had to be reverted — `07f956c`/`76b1cc6`.) If a change *deliberately* diverges (a beyond-DAD production fix), that's allowed — but it must be an explicit, documented divergence with the dual-track/`*DADFaithful` pattern, not a silent redefinition of a claimed invariant.

## Workflow defaults

- **Language**: Korean for user-facing responses. Code/comments in English.
- **Tools allowed**: in-process androguard, custom C++. **Forbidden**: jadx, any JVM/subprocess decompiler, prebuild of full APK.
- **Decompile model**: lazy per-class on-demand (JEB-style). Cache results.
- **Permissions**: `--dangerously-skip-permissions` is set — no pre-approval for tool calls.
- **Docs gate**: a `PreToolUse(Bash)` hook ([.claude/docs-precommit-check.sh](.claude/docs-precommit-check.sh)) blocks `git commit` / `git push` until the project docs (`README.md`, `CLAUDE.md`, `docs/*.md`) have been reviewed for drift against the change and any inaccuracies fixed in the same commit. After reviewing, re-run the same command prefixed with `DOCS_CHECKED=1` to bypass (e.g. `DOCS_CHECKED=1 git commit -m "..."`).
- **Adversarial-review gate (MANDATORY after any fix)**: a `PreToolUse(Bash)` hook ([.claude/review-precommit-check.sh](.claude/review-precommit-check.sh)) blocks `git commit` / `git push` whose change touches production source (`native/**`, `vendor/dexkit_core/Core/**`, `src/dexllm/**` — `.cpp/.cc/.h/.hpp/.py`) until an **adversarial code review** has been run and its findings addressed. This is not optional: a decompiler type/dataflow change can be subtly wrong in a way tests miss. Required steps before committing a fix — **(0) HACK SELF-CHECK (root-cause, not output masking):** before reviewing, confirm the fix addresses the ROOT of the defect rather than masking a symptom at the output/late layer. A change that suppresses or rewrites **Writer / dast OUTPUT** to hide a defect whose true origin is the **IR builder / dataflow / control-flow** (opcode_ins, instruction, dataflow, graph, control_flow) is a **HACK** — even when the emitted text looks correct, the AST and other consumers still carry the defect. If it is a hack, **do NOT commit — RECONSIDER and redo it at the originating layer** ("structural defects must be fixed at the IR level, not in Writer output"). Only genuine beyond-DAD emit divergences (return-literal / catch-clamp / `<clinit>` `static{}`) legitimately live in the Writer; a defect with an earlier structural origin does not. The criteria are written out as eight RUNNABLE checks (HG1–HG8: origin layer, every reader of the input, views agree mechanically, no value-sniffing, no silent re-derivation, no new convention without a guard, no incidental guarantee, removal observable) in [docs/hack-gate.md](docs/hack-gate.md), with dexllm#87 worked through as the first application; a criterion whose check was not run is unexamined, not passed. Precedent: the v0.1.12 void-invoke "fix" masked in `Writer::visit_assign`, left `this = voidcall` in the AST, and was **rewritten at the IR builder** (v0.1.13). (1) spawn **≥2 INDEPENDENT reviewer agents** on the diff (Agent tool: `compound-engineering:ce-adversarial-reviewer` + `ce-correctness-reviewer`, or the `code-review` skill), each trying to CONSTRUCT a breaking input; (2) triage every finding (CONFIRMED/PLAUSIBLE/REFUTED) and fix the real ones; (3) re-verify — **a/b (fix on vs off) 0-regression on the relevant axes + parity 28/28 + 0-crash sweep**, and remove any temporary a/b env-gate (never ship a toggle for the fix). Then re-run the same command prefixed with `REVIEWED=1` (combine with the docs gate: `DOCS_CHECKED=1 REVIEWED=1 git commit -m "..."`). Docs-only / test-only / config-only commits are not gated. This codifies the established practice (the type-inference cascade + mirror fixes were all shipped this way; the v0.1.12→v0.1.13 void-invoke rewrite is the canonical hack→root-cause case). See [[feedback-adversarial-review-after-fix]] and [[feedback-no-hack-root-cause-fix]].
- **External analysers run inside a memory cap**: `scripts/capped.sh <cmd>` (its own cgroup scope, `MemoryMax`, no swap). A third-party decompiler once reached 119 GB RSS here. The `PreToolUse(Bash)` hook [.claude/uncapped-analyser-check.sh](.claude/uncapped-analyser-check.sh) blocks an uncapped third-party binary unless prefixed `UNCAPPED=1`.
- **`/tmp` is a tmpfs (RAM)**: reviewer worktrees go on DISK via `scripts/review-worktree.sh` (it excludes `build/` and `.venv/` — a reviewer rebuilds in its copy — and symlinks `test_apk/`) and are dropped when the review ends. Long-lived artefacts (a/b captures, harnesses, the jadx oracle) live on disk under `~/Project/`, not `/tmp`. Concurrent reviewers each get a private tree AND a private scratch path.

## C++ → Python rebuild loop

Every C++ change requires two atomic steps in this exact order:
1. `cd build/cp*-cp*-* && ninja` (scikit-build-core's platform build dir — name varies by OS/Python; don't hardcode `linux_x86_64`)
2. `pip install -e . --no-build-isolation` (from repo root)

A `PostToolUse` hook reminds when files under `vendor/dexkit_core/Core/` or `native/binding/` are edited. Run `/dexkit-build` to do both steps correctly.

## Memory safety — ASan checked (2026-05-28)

DexKit C++ side is ASan-clean. Build with:
```bash
cmake -B build/asan -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_CXX_FLAGS="-fsanitize=address -fno-omit-frame-pointer -g" \
    -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address" .
ninja -C build/asan
```
Run with:
```bash
LD_PRELOAD="$(gcc -print-file-name=libstdc++.so.6) $(gcc -print-file-name=libasan.so)" \
    ASAN_OPTIONS="detect_leaks=1:halt_on_error=0:abort_on_error=0:verify_asan_link_order=0" \
    LSAN_OPTIONS="suppressions=/tmp/lsan_suppress.txt" \
    python ...
```
Last run: 31,639 methods across 4 APKs — 0 leaks (DexKit code), 0 UAF, 0 invalid reads, 0 crashes. The library-order workaround (libstdc++ preloaded first) is needed because our `try/catch` around `std::stoi` exercises `__cxa_throw`. Background dependencies (lxml, cryptography, greenlet) leak some module-init memory; suppression filter at `/tmp/lsan_suppress.txt` filters those.

## Regression verification

Default success criterion for any decompiler change: **29 C++ suites in `tests/parity/` must remain at 0 failures** (28 DAD/regression parity + the dexllm#50 `thread_pool_selfdestruct_test`), and end-to-end decompilation on `test_apk/APK/com.example.android.tvleanback.apk` must not crash.

Run parity sweep (build + run all 29 via CMake/CTest):
```bash
cd build/cp*-cp*-* && \
    ninja parity_tests && ctest --output-on-failure
```
Expected tail: `100% tests passed, 0 tests failed out of 29`.

End-to-end smoke check:
```bash
python -c "import dexllm; dk = dexllm.DexKit('test_apk/APK/com.example.android.tvleanback.apk'); print(dk.decompile_class('Landroid/support/v4/app/Fragment;'))" | head -50
```

For deeper validation, compare against androguard DAD on the same method:
```bash
python -c "
from loguru import logger; logger.remove()
from androguard.misc import AnalyzeAPK
from androguard.decompiler.decompile import DvMethod
a,d,dx = AnalyzeAPK('test_apk/APK/com.example.android.tvleanback.apk')
for m in dx.find_methods(classname='Lcom/example/android/tvleanback/Utils;', methodname='getDisplaySize'):
    dv = DvMethod(m); dv.process(); print(dv.get_source())
"
```

### A narrowed corpus must SKIP, never fail

`$DEXLLM_TEST_APK` points the whole pytest suite at one sample, and CI has no `test_apk/` at all. An environment fact must produce a skip, never a failure: a non-vacuity floor goes through `conftest.require_corpus_shape(present, shape, regression)` (fails on the bundled corpus, skips under a narrowing). CI runs the suite corpus-less AND narrowed to the committed [tests/data/multidex.apk](tests/data/multidex.apk); run both before pushing (`pytest tests` via `.venv/bin/pytest`, with `test_apk` moved aside and restored).

## Test corpus

- Live corpus: `test_apk/APK/*.apk` (multi-APK)
- The old single `test.apk` no longer exists. Scripts that hardcode it must be updated.
- `lineageos_nexus5_framework-res.apk` — resources only, no dex.

## Skills available

- `/dexkit-build` — atomic ninja + pip install -e
- `/dexkit-sweep` — full-corpus regression sweep (crash/error/empty counts + throughput); primary success gate
- `/dexkit-decompile` — decompile one method or class via the DAD-aligned pipeline
- `/dexkit-diff` — side-by-side parity diff: androguard DAD (Python) vs DexKit-DAD (C++ port)
- `/jadx-diff` — side-by-side vs **jadx** (reference oracle) + the jadx-parity convergence gate (for porting jadx algorithms, Phase C onward)
- `/dexkit-bench` — head-to-head perf benchmark + output parity rate
- `/dexkit-trace` — reproduce + bisect + capture stack trace for crashes / hangs (gdb / py-spy)
- `/karpathy-guidelines` — four behavioral principles (re-read when needed)

### jadx-parity gate — MANDATORY when porting a jadx algorithm (Phase C onward)

Porting a jadx algorithm to C++ (the type-inference / structuring work the framework-classpath
oracle branch is the foundation for) must **validate against jadx as a test-time reference
oracle** — the exact pattern the DAD port uses with androguard. **jadx runtime stays forbidden
in the product** (embedded-only, no JVM/subprocess — [[feedback_decompiler_choice]]); jadx runs
ONLY in the dev/CI harness. Reimplementing jadx algorithms requires the **Apache-2.0 NOTICE**
attribution. Convergence is enforced **automatically** by a ratchet test, not a manual step:
- **`tests/test_jadx_parity.py`** — the AUTOMATIC gate. Runs the convergence metric (ours vs
  jadx) against the committed `tests/jadx_parity_baseline.json` and **FAILS on a regression**
  (`type_jaccard` drops below the floor, or `ours_invalid_java` rises above the ceiling). Runs as
  part of `pytest tests/`; jadx-availability + jadx-version gated (SKIPS in CI without jadx / on a
  version mismatch, like the AOSP-dataset-gated tests — never a false fail). A jadx-algorithm port
  that IMPROVES convergence raises `type_jaccard`; **ratchet the floor up in the baseline in the
  same change** (coverage-ratchet). Baseline pin: jadx 1.5.0, ours-vs-jadx `type_jaccard ≈ 0.352` (0.316 for the DAD port as it was).
- Manual companions: `scripts/jadx_parity.py` (the metric, run ad-hoc), the `/jadx-diff` skill
  (per-method side-by-side while porting), and `scripts/jadx_ref.py` (the jadx CLI oracle).

So the gate (ON TOP of the standard a/b 0-regression + parity 28/28 + 0-crash sweep + ≥2-reviewer
adversarial + HACK self-check): the ratchet test must pass (**ported axis converged toward jadx,
no other axis regressed**), the targeted methods now match jadx in `/jadx-diff`, and you **pin
jadx-sourced fixtures** for the specific decisions ported. jadx is a test-time reference oracle
only — `IsAssignable`-style; it never enters a product path (embedded-only). See
[.claude/skills/jadx-diff/SKILL.md](.claude/skills/jadx-diff/SKILL.md) and [[feedback-jadx-parity-gate]].

## Known structural patterns (don't re-derive)

- **Pipeline shape** (replaces the old L6 structurer + post-pass scheme):
  `descriptor → DexItemCodeSource → MethodSnapshotBuilder → DvMethod → Construct → BuildDefUse → SplitVariables → DeadCodeElimination → RegisterPropagation → PlaceDeclarations → SplitIfNodes → Simplify → IdentifyStructures → Writer.WriteMethod → Java text`. All passes mirror DAD's `decompile.py:DvMethod.process` step-by-step.
- **IR layer is DAD-faithful**: each instruction class has `Accept(Visitor&)` that mirrors DAD's `IR.visit(visitor)`. Writer (subclass of Visitor) implements all 47 `visit_X` methods 1:1 from DAD writer.py.
- **No more text post-passes**: structural defects must be fixed at the IR / structurer level (control_flow.py / dataflow.py mirrors), not in Writer output.
- **Slicer's `SLICER_CHECK` failures** are thrown as `std::runtime_error` (not aborts) so a single bad method doesn't kill the process. Don't revert.
- **External method refs** (entries in MethodIds without a ClassData in this dex) are detected via empty `access_flags` and produce empty Java output (matches DAD's effective behavior — DAD crashes on ExternalMethod, caller's try/except swallows).
