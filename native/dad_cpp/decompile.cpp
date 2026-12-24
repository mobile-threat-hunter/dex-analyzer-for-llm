// decompile.cpp — DAD decompile.py port (DvMethod only).

#include "decompile.h"

#include <algorithm>
#include <memory>
#include <string>

#include "basic_blocks.h"
#include "control_flow.h"
#include "dast.h"
#include "dataflow.h"
#include "flow.h"
#include "graph.h"
#include "instruction.h"
#include "instruction_dispatch.h"
#include "reference_types.h"
#include "util.h"
#include "writer.h"

#include <cstdio>
#include <cstdlib>

namespace dexkit::dad {

DvMethod::DvMethod(std::shared_ptr<const MethodSnapshot> snap)
    : snap_(std::move(snap)) {}

void DvMethod::Process() {
    if (!BuildProcessedGraph()) {
        // No usable graph. Distinguish:
        //   (a) External reference (access empty = no ClassDef in this dex)
        //       → emit empty string; this method's code lives elsewhere.
        //   (b) Abstract/native or empty-construct → emit signature.
        //
        // `access.empty()` is a PROXY for (a), and a package-private member has
        // access flags 0, i.e. an empty vector too. That was unreachable while
        // every method with a code item got a graph — dexllm#73 created the
        // route, and a package-private method with no decodable instruction then
        // DISAPPEARED from decompile_class with no declaration, no marker and no
        // error. `code_without_instructions` is set only when a code item
        // EXISTS, which an external reference never has, so it separates the two
        // exactly (adversarial review of dexllm#73).
        if (snap_ && snap_->meta.access.empty() &&
            !snap_->code_without_instructions) {
            source_ = "";  // external reference: nothing to emit
            return;
        }
        Writer w(snap_.get(), nullptr);
        w.WriteMethod();
        source_ = w.str();
        return;
    }
    Writer w(snap_.get(), graph_.get());
    w.WriteMethod();
    source_ = w.str();
    pc_map_ = w.pc_map();  // D-3 — (line ↔ dex offset)
}

AstValue DvMethod::ProcessAst() {
    if (!BuildProcessedGraph()) {
        // Native/abstract/external — DAD's get_ast with graph None still
        // emits the signature with body = null.
        JSONWriter jw(snap_.get(), nullptr);
        return jw.get_ast();
    }
    JSONWriter jw(snap_.get(), graph_.get());
    AstValue ast = jw.get_ast();
    pc_map_ = jw.pc_map();  // D-3 — (statement_seq ↔ dex offset)
    return ast;
}

bool DvMethod::BuildProcessedGraph() {
    if (!snap_ || !snap_->entry_block_id) return false;

    const MethodMeta& m = snap_->meta;

    // 1. Pre-populate Vmap with ThisParam/Param.
    //    DAD: DvMethod.__init__ lines 116-130.
    int start = static_cast<int>(snap_->registers_size)
              - static_cast<int>(snap_->ins_size);
    int num_param = 0;
    bool is_static = std::find(m.access.begin(), m.access.end(), "static")
                     != m.access.end();
    if (!is_static) {
        const std::string key = "v" + std::to_string(start);
        vmap_[key] = std::make_shared<ThisParam>(key, m.cls_name);
        lparams_.push_back(start);
        ++num_param;
    }
    for (const std::string& ptype : m.params_type) {
        int reg = start + num_param;
        const std::string key = "v" + std::to_string(reg);
        vmap_[key] = std::make_shared<Param>(key, ptype);
        declared_params_[key] = ptype;      // dexllm#86 — the DECLARED type
        lparams_.push_back(reg);
        num_param += static_cast<int>(GetTypeSize(ptype));
    }

    // 2. CFG construction.
    graph_ = Construct(*snap_, vmap_, gen_ret_);
    if (!graph_ || !graph_->entry) {
        // Construct returned empty — caller falls back to signature-only.
        return false;
    }
    // Beyond-DAD (dexllm#121): a copy of an uninitialized new-instance reads
    // the constructed object; hoist it past the <init> before any chain is built.
    if (HoistUninitializedCopies(*graph_)) graph_->number_ins();

    // 3. Dataflow analyses.
    //    lparams as string keys (DAD uses int keys; we use "v<N>").
    std::vector<std::string> lparam_keys;
    for (int reg : lparams_) lparam_keys.push_back("v" + std::to_string(reg));

    auto chains = BuildDefUse(*graph_, lparam_keys);

    // var_to_name (DAD): int-keyed lvars dict. DAD seeds `var_to_name` with
    // params, then `construct()` populates it with every register it sees
    // through `get_variables(vmap, reg)`. By the time `split_variables` runs,
    // var_to_name covers all locals too — that's what makes per-register
    // splitting work.
    // We mirror that by walking the full string-keyed vmap and converting
    // every `"vN"` key into its int form. (Previously we only copied params,
    // so SplitVariables saw an empty set of candidates and produced un-split
    // variables — the root of the IR-cycle / `v1` vs `v1_1` divergence.)
    std::unordered_map<int, IRFormPtr> lvars;
    for (const auto& [key, var] : vmap_) {
        if (key.empty() || key.front() != 'v') continue;
        try {
            const int reg = std::stoi(key.substr(1));
            lvars[reg] = var;
        } catch (...) {
            continue;
        }
    }
    RecordNumberArrays(*graph_, chains.ud, m.cls_name, declared_params_,
                       direct_supertypes_);
    SplitVariables(*graph_, lvars, chains.du, chains.ud);
    TypeParamsAndCopies(*graph_, lvars, declared_params_);
    // Beyond-DAD: an unsplit reused `this` register (`this = X`, invalid Java) is
    // materialised as a fresh local seeded `vX = this`. Only fires when a `this =`
    // would be emitted; on success the graph changed (injected copy + renumbered
    // locs), so the def-use chains are recomputed below before their consumers.
    bool mat_this = false;
    if (!is_static) {
        mat_this = MaterializeReusedThis(*graph_, lvars, start, m.cls_name,
                                         m.ret_type, m.name == "<init>",
                                         is_assignable_);
    }
    const bool mat_params =
        MaterializeNarrowParams(*graph_, lvars, declared_params_);
    // Beyond-DAD: re-type `<init>` constructor results from the now-finalized
    // base (split_variables can read a stale base for them — version order).
    // dexllm#86 — `declared_params_` is recorded where the `Param`s are built,
    // so the register numbering (the `this` slot, `GetTypeSize` for a wide
    // parameter) has ONE definition.  A version that IS a parameter has no
    // entry in `defs_of` for its incoming value, so the boolean def-anchor
    // cannot see it, and without this the pass could re-type an `int`
    // parameter and emit `p1 = true` under an `int p1` signature.
    // Recompute the chains BEFORE the type passes when the graph changed:
    // dexllm#94's narrow-integral pass reads them (FixInitResultTypes itself
    // changes no instruction and no loc, so they stay valid after it).
    if (mat_this || mat_params) {
        graph_->number_ins();
        chains = BuildDefUse(*graph_, lparam_keys);
    }
    FixInitResultTypes(*graph_, m.ret_type, declared_params_, &chains.ud);
    if (MaterializeReferenceParams(*graph_, lvars, chains.ud, m.cls_name,
                                   m.ret_type, declared_params_, direct_supertypes_)) {
        graph_->number_ins();
        chains = BuildDefUse(*graph_, lparam_keys);
    }
    JoinReferenceTypes(*graph_, lvars, chains.ud, m.cls_name, m.ret_type,
                       declared_params_, direct_supertypes_);
    DeadCodeElimination(*graph_, chains.du, chains.ud);
    // dexllm#93: record each fill-array-data target's type now that the type
    // passes have run, before RegisterPropagation can fold into the target.
    RecordFillArrayTypes(*graph_, chains.ud, declared_params_);
    // dexllm#125: a read of a field no call or store in this method can
    // change. The oracle answers for a final field no non-initializer method
    // of its class writes; inside that class's own `<init>` / `<clinit>` it is
    // still being written. A static field of ANOTHER class is not stable
    // either: its first read runs that class's `<clinit>`, so moving the read
    // past a call moves the initializer too.
    StableFieldFn stable_field;
    if (is_stable_final_field_) {
        stable_field = [this](std::string_view cls, std::string_view name,
                              std::string_view type, bool is_static) {
            const auto& m = snap_->meta;
            if (m.cls_name == cls && (m.name == "<init>" || m.name == "<clinit>"))
                return false;
            if (is_static && m.cls_name != cls) return false;
            return is_stable_final_field_(cls, name, type);
        };
    }
    RegisterPropagation(*graph_, chains.du, chains.ud, stable_field);
    TypeBitwiseNodes(*graph_);
    CastImpossibleTests(*graph_, direct_supertypes_);

    // dvars for PlaceDeclarations — string-keyed mirror of lvars.
    std::unordered_map<std::string, IRFormPtr> dvars;
    for (const auto& [reg, var] : lvars) {
        dvars["v" + std::to_string(reg)] = var;
    }
    PlaceDeclarations(*graph_, dvars, chains.du, chains.ud);

    // 4. Structural passes.
    SplitIfNodes(*graph_);
    Simplify(*graph_);
    graph_->compute_rpo();
    graph_->flow = CaptureFlow(*graph_, m.name == "<clinit>");
    auto idoms = graph_->immediate_dominators();
    IdentifyStructures(*graph_, idoms);

    return true;
}

}  // namespace dexkit::dad
