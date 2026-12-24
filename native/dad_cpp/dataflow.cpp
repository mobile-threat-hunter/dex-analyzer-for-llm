// dataflow.cpp — DAD dataflow.py port.
// See include/dataflow.h for entity list & status.

#include "dataflow.h"
#include "flow.h"

#include <algorithm>
#include <deque>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <iterator>
#include <memory>
#include <map>
#include <set>
#include <tuple>
#include <string>
#include <string_view>
#include <utility>

namespace dexkit::dad {

namespace {

// Helper: read an ins's LHS variable id (matches DAD `ins.get_lhs()` where
// non-None values are Variable objects keyed by their underlying register id).
// Returns empty string if no LHS (DAD's None case).
std::string GetLhsKey(const IRFormPtr& ins) {
    if (!ins) return {};
    auto opt = ins->GetLhsId();
    return opt.has_value() ? *opt : std::string{};
}

// Helper: drop a value from a vector (DAD's list.remove — first occurrence).
template <typename T>
void EraseFirst(std::vector<T>& v, const T& val) {
    auto it = std::find(v.begin(), v.end(), val);
    if (it != v.end()) v.erase(it);
}

// Helper: typed access to a node's loc-with-ins iterator (DummyNode returns
// empty; BasicBlock returns its loc_ins).
std::vector<std::pair<int, IRFormPtr>> LocWithIns(NodeBase* n) {
    if (auto* bb = dynamic_cast<BasicBlock*>(n)) {
        return bb->get_loc_with_ins();
    }
    return {};
}

}  // namespace

// =============================================================================
// BasicReachDef — DAD dataflow.py:27
// =============================================================================

BasicReachDef::BasicReachDef(Graph& graph,
                             const std::vector<std::string>& params)
    : g(graph) {
    // DAD: entry = graph.entry
    //      self.A[entry] = set(range(-1, -len(params) - 1, -1))
    //      for loc, param in enumerate(params, 1):
    //          self.defs[entry][param].add(-loc)
    //          self.def_to_loc[param].add(-loc)
    NodeBase* entry = graph.entry;
    if (entry) {
        auto& a_set = A[entry];
        for (size_t i = 0; i < params.size(); ++i) {
            const int loc = -static_cast<int>(i + 1);
            a_set.insert(loc);
            defs[entry][params[i]].insert(loc);
            def_to_loc[params[i]].insert(loc);
        }
    }
    // DAD: for node in graph.rpo:
    //          for i, ins in node.get_loc_with_ins():
    //              kill = ins.get_lhs()
    //              if kill is not None:
    //                  self.defs[node][kill].add(i)
    //                  self.def_to_loc[kill].add(i)
    //          for defs, values in self.defs[node].items():
    //              self.DB[node].add(max(values))
    for (NodeBase* node : graph.rpo) {
        for (const auto& [i, ins] : LocWithIns(node)) {
            std::string kill = GetLhsKey(ins);
            if (!kill.empty()) {
                defs[node][kill].insert(i);
                def_to_loc[kill].insert(i);
            }
        }
        auto dit = defs.find(node);
        if (dit != defs.end()) {
            for (const auto& [reg, vals] : dit->second) {
                if (!vals.empty()) DB[node].insert(*vals.rbegin());
            }
        }
        if (g.catch_edges.count(node) == 0) continue;
        Raised& raised = raised_[node];
        std::map<std::string, int> live;
        for (const auto& [i, ins] : LocWithIns(node)) {
            if (!ins) continue;
            if (MayThrow(*ins) != Raises::Nothing) {
                raised.any = true;
                for (const auto& [_, loc] : live) raised.defs.insert(loc);
            }
            const std::string reg = GetLhsKey(ins);
            if (reg.empty()) continue;
            live[reg] = i;
            if (!raised.any) raised.written.insert(reg);
        }
    }
}

std::set<int> BasicReachDef::SeenByHandlers(NodeBase* node) {
    const Raised& raised = raised_[node];
    if (!raised.any) return {};
    std::set<int> seen = R[node];
    for (const auto& reg : raised.written)
        for (int loc : def_to_loc[reg]) seen.erase(loc);
    seen.insert(raised.defs.begin(), raised.defs.end());
    return seen;
}

void BasicReachDef::run() {
    // DAD: nodes = list(self.g.rpo); while nodes: node = nodes.pop(0); ...
    std::vector<NodeBase*> nodes(g.rpo.begin(), g.rpo.end());
    while (!nodes.empty()) {
        NodeBase* node = nodes.front();
        nodes.erase(nodes.begin());

        // DAD: newR = set(); for pred in g.all_preds(node): newR.update(A[pred])
        std::set<int> newR;
        if (auto from = g.reverse_edges.find(node); from != g.reverse_edges.end())
            for (NodeBase* pred : from->second) {
                const auto& a = A[pred];
                newR.insert(a.begin(), a.end());
            }
        if (auto from = g.reverse_catch_edges.find(node); from != g.reverse_catch_edges.end())
            for (NodeBase* pred : from->second) {
                const auto a = SeenByHandlers(pred);
                newR.insert(a.begin(), a.end());
            }
        if (!newR.empty() && newR != R[node]) {
            R[node] = newR;
            for (NodeBase* suc : g.all_sucs(node)) {
                if (std::find(nodes.begin(), nodes.end(), suc) ==
                    nodes.end()) {
                    nodes.push_back(suc);
                }
            }
        }

        std::set<int> killed_locs;
        auto dit = defs.find(node);
        if (dit != defs.end()) {
            for (const auto& [reg, _] : dit->second) {
                auto kit = def_to_loc.find(reg);
                if (kit != def_to_loc.end()) {
                    killed_locs.insert(kit->second.begin(), kit->second.end());
                }
            }
        }

        std::set<int> Aset;
        for (int loc : R[node]) {
            if (killed_locs.find(loc) == killed_locs.end()) Aset.insert(loc);
        }
        std::set<int> newA(Aset);
        newA.insert(DB[node].begin(), DB[node].end());
        if (newA != A[node]) {
            A[node] = newA;
            for (NodeBase* suc : g.all_sucs(node)) {
                if (std::find(nodes.begin(), nodes.end(), suc) ==
                    nodes.end()) {
                    nodes.push_back(suc);
                }
            }
        }
    }
}

// =============================================================================
// update_chain — DAD dataflow.py:80
// =============================================================================
static std::vector<NodeBase*> HandlersSeeing(Graph& graph, int loc, Raises raises);

// Beyond-DAD: nothing reads the value defined at `loc`, but a handler runs when
// computing it throws. DAD drops it. A read that can only fail to link (Kotlin's
// dead `Unit.INSTANCE`) still goes.
static bool HandlerNeeds(Graph& graph, int loc, const IRForm& ins) {
    const Raises raises = MayThrow(ins);
    return raises > Raises::Error && !HandlersSeeing(graph, loc, raises).empty();
}

void UpdateChain(Graph& graph, int loc, ChainMap& du, ChainMap& ud) {
    IRFormPtr ins = graph.get_ins_from_loc(loc);
    if (!ins) return;
    for (const auto& var : ins->get_used_vars()) {
        VarLocKey ud_key{var, loc};
        std::vector<int> def_locs;
        auto udit = ud.find(ud_key);
        if (udit != ud.end()) {
            std::set<int> uniq(udit->second.begin(), udit->second.end());
            def_locs.assign(uniq.begin(), uniq.end());
        }
        for (int def_loc : def_locs) {
            VarLocKey du_key{var, def_loc};
            auto& du_vec = du[du_key];
            EraseFirst(du_vec, loc);
            auto& ud_vec = ud[ud_key];
            EraseFirst(ud_vec, def_loc);
            auto ud_it = ud.find(ud_key);
            if (ud_it != ud.end() && ud_it->second.empty()) {
                ud.erase(ud_it);
            }
            if (def_loc >= 0 && du_vec.empty()) {
                du.erase(du_key);
                IRFormPtr def_ins = graph.get_ins_from_loc(def_loc);
                if (!def_ins) continue;
                if (def_ins->is_call()) {
                    def_ins->remove_defined_var();
                } else if (def_ins->has_side_effect() ||
                           HandlerNeeds(graph, def_loc, *def_ins)) {
                    continue;
                } else {
                    UpdateChain(graph, def_loc, du, ud);
                    graph.remove_ins(def_loc);
                }
            }
        }
    }
}

// Beyond-DAD: the handlers of the block holding `loc` that can see `raises`, in
// order.
static std::vector<NodeBase*> HandlersSeeing(Graph& graph, int loc, Raises raises) {
    std::vector<NodeBase*> out;
    auto it = graph.catch_edges.find(graph.get_node_from_loc(loc));
    if (it == graph.catch_edges.end()) return out;
    for (NodeBase* h : it->second) {
        auto* bb = dynamic_cast<BasicBlock*>(h);
        if (!bb || Sees(bb->catch_alternatives, raises)) out.push_back(h);
    }
    return out;
}

// =============================================================================
// dead_code_elimination — DAD dataflow.py:116
// =============================================================================
void DeadCodeElimination(Graph& graph, ChainMap& du, ChainMap& ud) {
    std::vector<NodeBase*> rpo_snapshot(graph.rpo.begin(), graph.rpo.end());
    for (NodeBase* node : rpo_snapshot) {
        for (const auto& [i, ins] : LocWithIns(node)) {
            if (!ins) continue;
            std::string reg = GetLhsKey(ins);
            if (reg.empty()) continue;
            VarLocKey key{reg, i};
            if (du.find(key) == du.end()) {
                if (ins->is_call()) {
                    ins->remove_defined_var();
                } else if (ins->has_side_effect() || HandlerNeeds(graph, i, *ins)) {
                    continue;
                } else {
                    UpdateChain(graph, i, du, ud);
                    graph.remove_ins(i);
                }
            }
        }
    }
}

// =============================================================================
// clear_path_node / clear_path — DAD dataflow.py:148/162
// =============================================================================
// Beyond-DAD (dexllm#124): does the instruction run a call anywhere in its
// tree — as itself, as an assignment's rhs, or nested in an operand
// (`this.g = bump()`, `if (next() > 0)`)? `is_call()` answers for the root.
static bool ContainsCall(const IRForm* e, int depth = 0) {
    if (!e) return false;
    if (depth > 256 || e->is_call()) return true;  // too deep: assume it might
    for (const auto& [k, child] : e->var_map)
        if (child.get() != e && ContainsCall(child.get(), depth + 1)) return true;
    for (const auto& r : e->get_rhs())
        if (r.get() != e && ContainsCall(r.get(), depth + 1)) return true;
    return false;
}

// Beyond-DAD (dexllm#125): does the instruction read memory a call can
// change — a field (unless `stable_field` says it cannot change) or an array
// element — anywhere in its tree?
static bool ContainsMemoryRead(const IRForm* e, const StableFieldFn* stable_field,
                               int depth = 0) {
    if (!e) return false;
    if (depth > 256) return true;  // too deep: assume it might
    if (dynamic_cast<const ArrayLoadExpression*>(e)) return true;
    if (auto* ie = dynamic_cast<const InstanceExpression*>(e))
        if (!stable_field || !*stable_field ||
            !(*stable_field)(ie->clsdesc(), ie->name(), ie->ftype(), false))
            return true;
    if (auto* se = dynamic_cast<const StaticExpression*>(e))
        if (!stable_field || !*stable_field ||
            !(*stable_field)(se->clsdesc(), se->name(), se->ftype(), true))
            return true;
    for (const auto& [k, child] : e->var_map)
        if (child.get() != e &&
            ContainsMemoryRead(child.get(), stable_field, depth + 1))
            return true;
    for (const auto& r : e->get_rhs())
        if (r.get() != e && ContainsMemoryRead(r.get(), stable_field, depth + 1))
            return true;
    return false;
}

// Beyond-DAD: a cast or an integer division, whose exception depends on the
// value it is given. A null dereference is not counted: reads of a stable field
// are not ordered (dexllm#125), whatever they are read from.
static bool Checks(const IRForm& e) {
    return (dynamic_cast<const CheckCastExpression*>(&e) ||
            dynamic_cast<const BinaryExpression*>(&e)) &&
           RaisedBy(e) > Raises::Error;
}

static bool ContainsCheck(const IRForm* e, int depth = 0) {
    if (!e) return false;
    if (depth > 256 || Checks(*e)) return true;  // too deep: assume it might
    for (const auto& [k, child] : e->var_map)
        if (child.get() != e && ContainsCheck(child.get(), depth + 1)) return true;
    for (const auto& r : e->get_rhs())
        if (r.get() != e && ContainsCheck(r.get(), depth + 1)) return true;
    return false;
}

static bool ClearPathNode(Graph& graph, const std::string& reg, int loc1,
                          int loc2, bool side_effects_block,
                          const LoopInfo* loops);

// Beyond-DAD: can code run from one of `handlers` read the value `var` has when
// the handler is entered?
static bool ReadFrom(Graph& graph, const std::vector<NodeBase*>& handlers,
                     const std::string& var) {
    std::unordered_set<NodeBase*> seen;
    std::vector<NodeBase*> work = handlers;
    while (!work.empty()) {
        NodeBase* n = work.back();
        work.pop_back();
        if (!seen.insert(n).second) continue;
        bool written = false;
        for (const auto& [_, ins] : LocWithIns(n)) {
            if (!ins) continue;
            const auto used = ins->get_used_vars();
            if (std::find(used.begin(), used.end(), var) != used.end()) return true;
            if ((written = GetLhsKey(ins) == var)) break;
        }
        const auto next = written ? graph.catch_edges[n] : graph.all_sucs(n);
        work.insert(work.end(), next.begin(), next.end());
    }
    return false;
}

bool ClearPathNode(Graph& graph, const std::string& reg, int loc1, int loc2,
                   bool side_effects_block) {
    return ClearPathNode(graph, reg, loc1, loc2, side_effects_block, nullptr);
}

static bool ClearPathNode(Graph& graph, const std::string& reg, int loc1,
                          int loc2, bool side_effects_block,
                          const LoopInfo* loops) {
    for (int loc = loc1; loc < loc2; ++loc) {
        IRFormPtr ins = graph.get_ins_from_loc(loc);
        if (!ins) continue;
        if (reg == kStaticReadReg) {
            if (ContainsCall(ins.get()) ||
                dynamic_cast<StaticInstruction*>(ins.get()))
                return false;
            continue;
        }
        std::string lhs = GetLhsKey(ins);
        if (reg == kHandlerReadReg) {
            if (!lhs.empty() && ReadFrom(graph, loops->handlers, lhs)) return false;
            continue;
        }
        if (!reg.empty() && lhs == reg) return false;
        if (side_effects_block && ins->has_side_effect()) return false;
        // Nor by a cast or a division: the call after it runs only when it did
        // not throw.
        if (reg.empty() && loops && loops->reads_block &&
            (ContainsMemoryRead(ins.get(), loops->stable_field) ||
             ContainsCheck(ins.get())))
            return false;
    }
    return true;
}

// Beyond-DAD (dexllm#123) — iterative Tarjan over all_sucs.
std::unordered_set<NodeBase*> CycleBlocks(Graph& graph) {
    std::unordered_set<NodeBase*> out;
    std::unordered_map<NodeBase*, int> index, low;
    std::unordered_set<NodeBase*> on_stack;
    std::vector<NodeBase*> stack;
    int counter = 0;
    for (NodeBase* root : graph.nodes) {
        if (index.count(root)) continue;
        std::vector<std::pair<NodeBase*, size_t>> work{{root, 0}};
        index[root] = low[root] = counter++;
        stack.push_back(root);
        on_stack.insert(root);
        while (!work.empty()) {
            auto& [v, next] = work.back();
            auto succs = graph.all_sucs(v);
            if (next < succs.size()) {
                NodeBase* w = succs[next++];
                if (w == v) out.insert(v);  // self-edge
                if (!index.count(w)) {
                    index[w] = low[w] = counter++;
                    stack.push_back(w);
                    on_stack.insert(w);
                    work.push_back({w, 0});
                } else if (on_stack.count(w)) {
                    low[v] = std::min(low[v], index[w]);
                }
                continue;
            }
            NodeBase* done = v;
            work.pop_back();
            if (!work.empty())
                low[work.back().first] = std::min(low[work.back().first], low[done]);
            if (low[done] == index[done]) {
                std::vector<NodeBase*> scc;
                NodeBase* w = nullptr;
                do {
                    w = stack.back();
                    stack.pop_back();
                    on_stack.erase(w);
                    scc.push_back(w);
                } while (w != done);
                if (scc.size() > 1) out.insert(scc.begin(), scc.end());
            }
        }
    }
    return out;
}

// Beyond-DAD (dexllm#123): can `node` reach itself again without entering
// `avoid` (normal and exception edges)?
static bool ReachesAvoiding(Graph& graph, NodeBase* node, NodeBase* avoid) {
    std::unordered_set<NodeBase*> seen;
    std::vector<NodeBase*> work;
    for (NodeBase* s : graph.all_sucs(node)) work.push_back(s);
    while (!work.empty()) {
        NodeBase* n = work.back();
        work.pop_back();
        if (n == node) return true;
        if (n == avoid || !seen.insert(n).second) continue;
        for (NodeBase* s : graph.all_sucs(n)) work.push_back(s);
    }
    return false;
}

bool ClearPath(Graph& graph, const std::string& reg, int loc1, int loc2,
               bool side_effects_block,
               LoopInfo* loops) {
    NodeBase* node1 = graph.get_node_from_loc(loc1);
    NodeBase* node2 = graph.get_node_from_loc(loc2);
    // The use's block is on a cycle that avoids the definition's block: the
    // use runs again without the definition running again (a definition on
    // the way round re-runs, and its value is the one read). Moving the
    // definition to the use would then evaluate it once per iteration, so
    //  - an expression with a side effect (`reg` empty: the side-effect
    //    branch) must not move at all — a call would run N times;
    //  - any other one is safe only if nothing after the use in its block,
    //    on the way round, changes what it reads: a redefinition of `reg`,
    //    and, unless it is a plain register copy, a side effect.
    bool loops_back = false;
    if (loops && node1 != node2 && node2 && loops->cycles.count(node2)) {
        auto key = std::make_pair(node2, node1);
        auto it = loops->reaches_avoiding.find(key);
        if (it == loops->reaches_avoiding.end())
            it = loops->reaches_avoiding
                     .emplace(key, ReachesAvoiding(graph, node2, node1))
                     .first;
        loops_back = it->second;
    }
    if (loops_back) {
        if (reg.empty()) return false;
        auto* bb2 = dynamic_cast<BasicBlock*>(node2);
        if (!bb2 || !bb2->has_ins_range ||
            !ClearPathNode(graph, reg, loc2, bb2->ins_range_hi,
                           side_effects_block, loops))
            return false;
    }
    if (node1 == node2) {
        return ClearPathNode(graph, reg, loc1 + 1, loc2, side_effects_block, loops);
    }
    auto* bb1 = dynamic_cast<BasicBlock*>(node1);
    if (!bb1 || !bb1->has_ins_range) return false;
    if (!ClearPathNode(graph, reg, loc1 + 1, bb1->ins_range_hi,
                       side_effects_block, loops))
        return false;
    auto path = BuildPath(graph, node1, node2);
    for (NodeBase* p : path) {
        auto* bb = dynamic_cast<BasicBlock*>(p);
        if (!bb || !bb->has_ins_range) continue;
        const int lo = bb->ins_range_lo;
        const int hi = bb->ins_range_hi;
        const int end_loc = (lo <= loc2 && loc2 <= hi) ? loc2 : hi;
        if (!ClearPathNode(graph, reg, lo, end_loc, side_effects_block, loops))
            return false;
    }
    return true;
}

// =============================================================================
// register_propagation — DAD dataflow.py:190
// =============================================================================
// Beyond-DAD (dexllm#122): does what is raised at loc `a` reach the same
// exception handlers as at loc `b`?
static bool SameExceptionHandlers(Graph& graph, int a, int b, Raises raises) {
    return HandlersSeeing(graph, a, raises) == HandlersSeeing(graph, b, raises);
}

// Beyond-DAD (dexllm#124): how many times does `ins` read `vid`? A node's
// var_map keys each operand once, so a node that names one operand twice
// (`invoke {v1, v3, v0, v0}`, `v0 * v0`, `{v0, v0}`, `a[v0] = v0`,
// `v0.next = v0`, `v0 != v0`) says so through its own operand list. An assignment's lhs is not a read, so it starts at the rhs.
static int DirectRefs(const IRForm* e, const std::string& vid) {
    if (auto* inv = dynamic_cast<const InvokeInstruction*>(e))
        return static_cast<int>(std::count(inv->args().begin(), inv->args().end(), vid)) +
               (inv->base() == vid ? 1 : 0);
    if (auto* fa = dynamic_cast<const FilledArrayExpression*>(e))
        return static_cast<int>(std::count(fa->args().begin(), fa->args().end(), vid));
    if (auto* be = dynamic_cast<const BinaryExpression*>(e)) {
        return (be->arg1_id() == vid ? 1 : 0) + (be->arg2_id() == vid ? 1 : 0);
    }
    if (auto* ce = dynamic_cast<const ConditionalExpression*>(e))
        return (ce->arg1_id() == vid ? 1 : 0) + (ce->arg2_id() == vid ? 1 : 0);
    if (auto* as = dynamic_cast<const ArrayStoreInstruction*>(e))
        return (as->rhs_id() == vid ? 1 : 0) + (as->array_id() == vid ? 1 : 0) +
               (as->index_id() == vid ? 1 : 0);
    if (auto* ii = dynamic_cast<const InstanceInstruction*>(e))
        return (ii->lhs_id() == vid ? 1 : 0) + (ii->rhs_id() == vid ? 1 : 0);
    return 1;
}
static int SubtreeUses(const IRForm* e, const std::string& vid, int depth) {
    if (!e || depth > 256) return 0;
    int n = 0;
    for (const auto& [k, child] : e->var_map) {
        if (!child || child.get() == e) continue;
        if (k == vid && child->is_ident()) n += DirectRefs(e, vid);
        else n += SubtreeUses(child.get(), vid, depth + 1);
    }
    return n;
}
static int UseCount(const IRFormPtr& ins, const std::string& vid) {
    auto rhs = ins->get_rhs();
    if (rhs.empty()) return SubtreeUses(ins.get(), vid, 0);
    int n = 0;
    for (const auto& r : rhs) {
        if (!r) continue;
        if (r->is_ident() && r->Vid() == vid) ++n;
        else n += SubtreeUses(r.get(), vid, 1);
    }
    return n;
}

// Beyond-DAD (dexllm#95): does `e` read `vid` as an operand of a `cmp-*` whose
// value is used? Such a compare is written `a > b ? 1 : (a == b ? 0 : -1)`, each
// operand twice. One that an `if` tests is written `a < b`.
static bool ReadByComparedValue(const IRForm* e, const std::string& vid,
                                bool tested = false, int depth = 0) {
    if (!e || depth > 256) return false;
    auto* cmp = dynamic_cast<const BinaryCompExpression*>(e);
    if (cmp && !tested && (cmp->arg1_id() == vid || cmp->arg2_id() == vid))
        return true;
    const bool is_test = dynamic_cast<const ConditionalZExpression*>(e);
    for (const auto& [_, child] : e->var_map)
        if (child && child.get() != e && !child->is_ident() &&
            ReadByComparedValue(child.get(), vid, is_test, depth + 1))
            return true;
    return false;
}

// Beyond-DAD (dexllm#123): does the expression tree read a static field?
// Children are reached through `var_map`, as every IR node keys its operands.
static bool ContainsStaticRead(const IRForm* e, int depth = 0) {
    if (!e || depth > 256) return e != nullptr;  // too deep: assume it might
    if (dynamic_cast<const StaticExpression*>(e)) return true;
    for (const auto& [k, child] : e->var_map)
        if (child.get() != e && ContainsStaticRead(child.get(), depth + 1))
            return true;
    return false;
}

// Beyond-DAD (dexllm#126): can a run leave `from` and never enter `through`?
// Either it reaches the end of the method (a block with no normal successor)
// or it stays forever in a cycle no normal edge leaves (an infinite loop, or
// one left only by an exception: `for (;;) q.take();`). If so, `through` does
// not post-dominate `from`. A cycle with an exit edge is taken to terminate.
static bool ExitsAvoiding(Graph& graph, NodeBase* from, NodeBase* through) {
    std::unordered_set<NodeBase*> region;
    std::vector<NodeBase*> work;
    auto first = graph.sucs(from);
    if (first.empty()) return true;
    for (NodeBase* s : first)
        if (s != through) work.push_back(s);
    while (!work.empty()) {
        NodeBase* n = work.back();
        work.pop_back();
        if (!region.insert(n).second) continue;
        auto next = graph.sucs(n);
        if (next.empty()) return true;
        for (NodeBase* s : next)
            if (s != through) work.push_back(s);
    }
    // Terminal cycles in `region` (iterative Tarjan, as CycleBlocks).
    std::unordered_map<NodeBase*, int> index, low;
    std::unordered_set<NodeBase*> on_stack;
    std::vector<NodeBase*> stack;
    int counter = 0;
    for (NodeBase* root : region) {
        if (index.count(root)) continue;
        std::vector<std::pair<NodeBase*, size_t>> dfs{{root, 0}};
        index[root] = low[root] = counter++;
        stack.push_back(root);
        on_stack.insert(root);
        while (!dfs.empty()) {
            auto& [v, next] = dfs.back();
            auto succs = graph.sucs(v);
            if (next < succs.size()) {
                NodeBase* w = succs[next++];
                if (!region.count(w)) continue;
                if (!index.count(w)) {
                    index[w] = low[w] = counter++;
                    stack.push_back(w);
                    on_stack.insert(w);
                    dfs.push_back({w, 0});
                } else if (on_stack.count(w)) {
                    low[v] = std::min(low[v], index[w]);
                }
                continue;
            }
            NodeBase* done = v;
            dfs.pop_back();
            if (!dfs.empty())
                low[dfs.back().first] =
                    std::min(low[dfs.back().first], low[done]);
            if (low[done] != index[done]) continue;
            std::unordered_set<NodeBase*> scc;
            NodeBase* w = nullptr;
            do {
                w = stack.back();
                stack.pop_back();
                on_stack.erase(w);
                scc.insert(w);
            } while (w != done);
            bool cycle = scc.size() > 1;
            bool leaves = false;
            for (NodeBase* m : scc)
                for (NodeBase* t : graph.sucs(m)) {
                    if (t == m) cycle = true;
                    if (!scc.count(t)) leaves = true;
                }
            if (cycle && !leaves) return true;
        }
    }
    return false;
}

void RecordFillArrayTypes(
    Graph& graph, const ChainMap& ud,
    const std::unordered_map<std::string, std::string>& declared_params) {
    for (NodeBase* node : graph.nodes) {
        for (const auto& [i, ins] : LocWithIns(node)) {
            auto* fill = dynamic_cast<FillArrayExpression*>(ins.get());
            if (!fill) continue;
            auto rit = fill->var_map.find(fill->reg_id());
            if (rit == fill->var_map.end() || !rit->second) continue;
            const IRForm* reg = rit->second.get();
            std::string agreed;
            bool unknown = false;
            auto take = [&](const std::string& t) {
                if (t.empty()) { unknown = true; return; }
                if (agreed.empty()) agreed = t;
                else if (agreed != t) unknown = true;
            };
            auto dit = ud.find(VarLocKey{fill->reg_id(), i});
            if (dit == ud.end() || dit->second.empty()) {
                unknown = true;
            } else {
                for (int def : dit->second) {
                    if (def < 0) {
                        // a parameter's incoming value: its DECLARED type
                        auto dp = declared_params.find(reg->Vid());
                        take(dp != declared_params.end() ? dp->second
                                                         : std::string());
                        continue;
                    }
                    IRFormPtr d = graph.get_ins_from_loc(def);
                    auto rhs = d ? d->get_rhs() : std::vector<IRFormPtr>{};
                    take(rhs.empty() || !rhs[0] ? std::string()
                                                : rhs[0]->get_type());
                }
            }
            fill->set_array_type(unknown ? std::string("?") : agreed);
        }
    }
}

// Beyond-DAD (dexllm#125): the operands of `e` in the order Java evaluates
// them. A node keys each operand once in `var_map`, by the id its own operand
// list names, so a substituted expression is found under the id it replaced.
// `*ordered` is false for a node with more than one operand whose order this
// does not know.
static std::vector<const IRForm*> EvalOrderOperands(const IRForm* e,
                                                    bool* ordered) {
    std::vector<const IRForm*> out;
    *ordered = true;
    auto get = [&](const std::string& id) {
        auto it = e->var_map.find(id);
        if (it != e->var_map.end() && it->second && it->second.get() != e)
            out.push_back(it->second.get());
    };
    if (auto* as = dynamic_cast<const AssignExpression*>(e)) {
        if (as->rhs()) out.push_back(as->rhs().get());
    } else if (auto* inv = dynamic_cast<const InvokeInstruction*>(e)) {
        if (!inv->base().empty()) get(inv->base());
        for (const auto& a : inv->args()) get(a);
    } else if (auto* fa = dynamic_cast<const FilledArrayExpression*>(e)) {
        for (const auto& a : fa->args()) get(a);
    } else if (auto* be = dynamic_cast<const BinaryExpression*>(e)) {
        get(be->arg1_id());
        get(be->arg2_id());
    } else if (auto* ce = dynamic_cast<const ConditionalExpression*>(e)) {
        get(ce->arg1_id());
        get(ce->arg2_id());
    } else if (auto* st = dynamic_cast<const ArrayStoreInstruction*>(e)) {
        get(st->array_id());
        get(st->index_id());
        get(st->rhs_id());
    } else if (auto* ii = dynamic_cast<const InstanceInstruction*>(e)) {
        get(ii->lhs_id());
        get(ii->rhs_id());
    } else if (auto* al = dynamic_cast<const ArrayLoadExpression*>(e)) {
        get(al->array_id());
        get(al->idx_id());
    // Single-operand nodes name their operand explicitly: a `replace` that
    // re-points the operand to a new ident (MoveExpression, UnaryExpression)
    // leaves the old key in `var_map`, so counting `var_map` would see two.
    } else if (auto* mv = dynamic_cast<const MoveExpression*>(e)) {
        get(mv->rhs_id());
    } else if (auto* un = dynamic_cast<const UnaryExpression*>(e)) {
        get(un->arg_id());
    } else if (auto* cz = dynamic_cast<const ConditionalZExpression*>(e)) {
        get(cz->arg_id());
    } else if (auto* cc = dynamic_cast<const CheckCastExpression*>(e)) {
        get(cc->arg_id());
    } else if (auto* sw = dynamic_cast<const SwitchExpression*>(e)) {
        get(sw->src_id());
    } else if (auto* rt = dynamic_cast<const ReturnInstruction*>(e)) {
        if (rt->arg()) get(*rt->arg());
    } else if (auto* na = dynamic_cast<const NewArrayExpression*>(e)) {
        get(na->size_id());
    } else if (auto* fl = dynamic_cast<const FillArrayExpression*>(e)) {
        get(fl->reg_id());
    } else if (auto* rf = dynamic_cast<const RefExpression*>(e)) {
        get(rf->ref_id());
    } else if (auto* ie = dynamic_cast<const InstanceExpression*>(e)) {
        get(ie->arg_id());
    } else if (auto* si = dynamic_cast<const StaticInstruction*>(e)) {
        get(si->rhs_id());
    } else if (auto* ln = dynamic_cast<const ArrayLengthExpression*>(e)) {
        get(ln->array_id());
    } else {
        const auto lhs = e->GetLhsId();
        for (const auto& [k, child] : e->var_map) {
            if (!child || child.get() == e || (lhs && k == *lhs)) continue;
            out.push_back(child.get());
        }
        if (out.size() > 1) *ordered = false;
    }
    return out;
}

// Beyond-DAD (dexllm#125): one evaluation step of an instruction tree, in
// Java order. `origin` is the loc of the instruction the step came from (an
// expression RegisterPropagation folded in keeps the loc it was defined at).
struct EvalStep {
    int origin;
    bool writes;  // a call or a store: can change memory
    // reads memory a write can change (a field or an element), or is a cast or
    // a division, which a write after it runs only after
    bool reads;
    bool from_def;
};

static void CollectEvalSteps(
    const IRForm* e, int origin, const std::string& var, const IRForm* def,
    int def_loc, bool from_def,
    const std::unordered_map<const IRForm*, int>& origins,
    const StableFieldFn& stable_field,
    std::vector<EvalStep>& out, bool* ordered, int depth) {
    if (!e) return;
    if (depth > 256) { *ordered = false; return; }
    auto oit = origins.find(e);
    if (oit != origins.end()) origin = oit->second;
    bool node_ordered = true;
    auto ops = EvalOrderOperands(e, &node_ordered);
    for (const IRForm* op : ops) {
        if (!from_def && op->is_ident() && op->Vid() == var) {
            // The use of `var` the definition would replace.
            if (!node_ordered) *ordered = false;
            CollectEvalSteps(def, def_loc, var, def, def_loc, true, origins,
                             stable_field, out, ordered, depth + 1);
            continue;
        }
        CollectEvalSteps(op, origin, var, def, def_loc, from_def, origins,
                         stable_field, out, ordered, depth + 1);
    }
    const bool writes = (e->is_call() &&
                         !dynamic_cast<const AssignExpression*>(e)) ||
                        dynamic_cast<const ArrayStoreInstruction*>(e) ||
                        dynamic_cast<const StaticInstruction*>(e) ||
                        dynamic_cast<const InstanceInstruction*>(e) ||
                        dynamic_cast<const FillArrayExpression*>(e);
    // A read of a field no write in this method can change (a final field
    // read outside its own class's initializer) is not ordered against
    // anything; the oracle answers false when it does not know.
    bool reads = dynamic_cast<const ArrayLoadExpression*>(e) != nullptr;
    if (auto* ie = dynamic_cast<const InstanceExpression*>(e))
        reads = !stable_field ||
                !stable_field(ie->clsdesc(), ie->name(), ie->ftype(), false);
    if (auto* se = dynamic_cast<const StaticExpression*>(e))
        reads = !stable_field ||
                !stable_field(se->clsdesc(), se->name(), se->ftype(), true);
    reads |= Checks(*e);
    if (writes || reads) out.push_back({origin, writes, reads, from_def});
}

// Beyond-DAD (dexllm#125): would substituting `def` (defined at `def_loc`)
// for `var` in `ins` (at `use_loc`) make Java evaluate two memory-touching
// steps in the opposite order to the bytecode? An operand Java evaluates
// earlier may already hold an expression folded in from a LATER bytecode
// position (`use(((long) next()), F)` — `next()` ran after `F` was read), and
// ClearPath, which scans only the instructions between the two locs, cannot
// see inside the use. A conflict is a write ordered against a write or a read.
static bool ReordersMemory(const IRFormPtr& ins, int use_loc,
                           const std::string& var, const IRFormPtr& def,
                           int def_loc,
                           const std::unordered_map<const IRForm*, int>& origins,
                           const StableFieldFn& stable_field) {
    std::vector<EvalStep> steps;
    bool ordered = true;
    CollectEvalSteps(ins.get(), use_loc, var, def.get(), def_loc, false,
                     origins, stable_field, steps, &ordered, 0);
    bool def_touches = false;
    for (const auto& s : steps) def_touches |= s.from_def;
    if (!def_touches) return false;
    if (!ordered) return true;
    for (size_t a = 0; a < steps.size(); ++a) {
        for (size_t b = a + 1; b < steps.size(); ++b) {
            const EvalStep& x = steps[a];
            const EvalStep& y = steps[b];
            if (x.from_def == y.from_def) continue;
            if (x.origin <= y.origin) continue;
            if ((x.writes && (y.writes || y.reads)) || (y.writes && x.reads))
                return true;
        }
    }
    return false;
}

void RegisterPropagation(Graph& graph, ChainMap& du, ChainMap& ud,
                         const StableFieldFn& stable_field) {
    // Beyond-DAD (dexllm#123): the CFG does not change during RP.
    LoopInfo loops{CycleBlocks(graph), {}};
    loops.stable_field = &stable_field;
    // Beyond-DAD (dexllm#126): memo of ExitsAvoiding(def block, use block).
    std::map<std::pair<NodeBase*, NodeBase*>, bool> exits_avoiding;
    // Beyond-DAD (dexllm#125): where each folded expression came from.
    std::unordered_map<const IRForm*, int> origins;
    bool change = true;
    while (change) {
        change = false;
        std::vector<NodeBase*> rpo_snapshot(graph.rpo.begin(),
                                            graph.rpo.end());
        for (NodeBase* node : rpo_snapshot) {
            for (const auto& [i, ins] : LocWithIns(node)) {
                if (!ins) continue;
                for (const auto& var : ins->get_used_vars()) {
                    VarLocKey ud_key{var, i};
                    auto udit = ud.find(ud_key);
                    if (udit == ud.end()) continue;
                    const auto& locs = udit->second;
                    if (locs.size() != 1) continue;
                    const int loc = locs[0];
                    if (loc < 0) continue;
                    // Beyond-DAD (dexllm#76) — a definition is never
                    // propagated INTO ITSELF.  `ud[{var, i}] == {i}` says the
                    // only definition of `var` reaching the use at `i` is the
                    // one `i` makes, which is a circular data dependency: a
                    // loop back edge carries `i`'s own def to `i`'s own use,
                    // and no other def reaches, i.e. the register is READ
                    // BEFORE IT IS EVER WRITTEN.  ART's runtime verifier
                    // rejects that; the structural verifier this port mirrors
                    // does not (instruction dataflow is out of its documented
                    // scope), so such a dex loads and `verify()` calls it valid
                    // in BOTH modes.  Substituting a value into its own
                    // computation is meaningless, and mechanically it splices
                    // `ins`'s own rhs underneath itself — `BinaryExpression::
                    // replace` does `var_map[old_v] = new_node`, so the node
                    // becomes its own operand and `get_used_vars` recurses
                    // without bound: an uncatchable SIGSEGV (a signal unwinds
                    // nothing, so the per-method catch and safe.py's deadline
                    // both miss it).  Upstream DAD has no such guard —
                    // dataflow.py goes from `if loc < 0: continue` (:219)
                    // straight to `get_ins_from_loc(loc)` (:221) — and it
                    // hits the identical defect on the identical bytes.
                    // Same family as the `SplitVariables` no-op recorded
                    // under "Root-cause fixes": a variable substituted
                    // into its own def chain.  Skipping is a pure no-op —
                    // everything below this point MUTATES (replace, the
                    // ud/du rewrite, remove_ins, change), nothing is read
                    // and abandoned, so no chain is left half-rewritten
                    // and the outer fixpoint cannot gain an iteration.
                    if (loc == i) continue;
                    IRFormPtr orig_ins = graph.get_ins_from_loc(loc);
                    if (!orig_ins) continue;
                    if (!orig_ins->is_propagable()) continue;

                    auto rhs_vec = orig_ins->get_rhs();
                    IRFormPtr rhs = rhs_vec.empty() ? nullptr : rhs_vec[0];
                    const bool rhs_is_const = rhs && rhs->is_const();
                    // Beyond-DAD (dexllm#95): a computation is not written twice.
                    if (rhs && !rhs->is_ident() &&
                        !dynamic_cast<const Constant*>(rhs.get())) {
                        const auto reader = ins->get_rhs();
                        if (ReadByComparedValue(
                                reader.empty() ? ins.get() : reader[0].get(), var))
                            continue;
                    }
                    if (rhs_is_const) {
                        // Beyond-DAD: a parameter, or a cast of one, counts as
                        // a constant, but its register can be written again.
                        bool safe = true;
                        for (const auto& var2 : orig_ins->get_used_vars())
                            safe = safe && ClearPath(graph, var2, loc, i, false, &loops);
                        if (!safe) continue;
                    } else {
                        VarLocKey du_key{var, loc};
                        auto duit = du.find(du_key);
                        if (duit == du.end()) continue;
                        if (duit->second.size() > 1) continue;
                        // Beyond-DAD (dexllm#123): a plain register copy
                        // (`v0 = v1`) reads only v1, which a call cannot
                        // change; only v1's redefinition can make moving it
                        // wrong. DAD blocks it on any side effect between --
                        // which a folded call (`v7 = charAt(..)`) used to
                        // escape, since the move it was folded into answered
                        // "no side effect".
                        const bool plain_copy =
                            dynamic_cast<MoveExpression*>(orig_ins.get()) &&
                            rhs && rhs->is_ident();
                        bool safe = true;
                        for (const auto& var2 : orig_ins->get_used_vars()) {
                            if (!ClearPath(graph, var2, loc, i, !plain_copy,
                                           &loops)) {
                                safe = false;
                                break;
                            }
                        }
                        if (!safe) continue;
                        // Beyond-DAD (dexllm#123): a static field read names
                        // no register — alone or inside an expression whose
                        // other operands are constants (`F + 1`, `A.length`)
                        // — so it never reached the loop above and
                        // nothing kept it from moving past a store to the
                        // field it reads (`int x = F; F = 7; use(x)` became
                        // `F = 7; use(F)`). It reads memory, so a side effect
                        // between that can write a static field blocks it: a
                        // call or an sput (kStaticReadReg says so to ClearPath).
                        if (ContainsStaticRead(rhs.get()) &&
                            !ClearPath(graph, kStaticReadReg, loc, i, true,
                                       &loops))
                            continue;
                    }
                    // Beyond-DAD (dexllm#122): a call can throw, and so can a
                    // cast, a division or a field read; which handler catches
                    // it is a property of the block it is in. Moving it into a
                    // block with different handlers (a constructor before a
                    // `try`, folded into its use inside it) changes what the
                    // method does on an exception -- and empties the block the
                    // try's structuring was anchored on. DAD propagates anyway.
                    // Every use is asked, so a value read in several places is
                    // not computed twice for being movable to only one of them.
                    if (rhs) {
                        const Raises raises = MayThrow(*rhs);
                        // A string may go into a `try`, not out of one.
                        auto* k = dynamic_cast<const Constant*>(rhs.get());
                        const bool in = k && k->get_type() == "Ljava/lang/String;" &&
                                        HandlersSeeing(graph, loc, raises).empty();
                        const auto uses = du.find(VarLocKey{var, loc});
                        const bool all =
                            in || uses == du.end() ||
                            std::all_of(uses->second.begin(), uses->second.end(),
                                        [&](int use) {
                                            return SameExceptionHandlers(graph, loc, use,
                                                                         raises);
                                        });
                        if (!all) continue;
                        // Nor past a write to a variable its handler reads:
                        // `x = f(); n = 2; use(x)` ran f() with the old `n`.
                        if (raises > Raises::Error && uses != du.end()) {
                            loops.handlers = HandlersSeeing(graph, loc, raises);
                            if (!loops.handlers.empty() &&
                                !std::all_of(uses->second.begin(), uses->second.end(),
                                             [&](int use) {
                                                 return ClearPath(graph, kHandlerReadReg,
                                                                  loc, use, false, &loops);
                                             }))
                                continue;
                        }
                        // Nor does it move past a side effect, for every use
                        // again: `x = (T) p; f(); x.g()` calls f() only when
                        // the cast did not throw. A cast of a parameter counts
                        // as a constant, so nothing above asked.
                        if (ContainsCheck(rhs.get()) && !orig_ins->has_side_effect() &&
                            uses != du.end() &&
                            !std::all_of(uses->second.begin(), uses->second.end(),
                                         [&](int use) {
                                             return ClearPath(graph, {}, loc, use, true,
                                                              &loops);
                                         }))
                            continue;
                    }
                    if (orig_ins->has_side_effect()) {
                        // Beyond-DAD (dexllm#124): an instruction that reads
                        // the register twice (`invoke {v1, v3, v0, v0}`) would
                        // get the definition at both places, so a call made
                        // once would run twice. DAD substitutes it anyway.
                        if (UseCount(ins, var) > 1) continue;
                        // Beyond-DAD (dexllm#125): nor past a memory read --
                        // the read ran after the call (`x = next(); W r = OBJ;
                        // r.m(x)` is not `OBJ.m(next())`).
                        loops.reads_block = true;
                        const bool clear =
                            ClearPath(graph, /*reg=*/{}, loc, i, true, &loops);
                        loops.reads_block = false;
                        if (!clear) continue;
                        // Beyond-DAD (dexllm#126): a call runs where it is
                        // written. Moving it into a block that some path from
                        // its own block skips (`x = f(); if (c) use(x)` ->
                        // `if (c) use(f())`) makes it run only on that path.
                        // DAD propagates anyway; dexllm#123 stopped the loop
                        // case, this is the branch one.
                        NodeBase* def_node = graph.get_node_from_loc(loc);
                        NodeBase* use_node = graph.get_node_from_loc(i);
                        if (def_node != use_node) {
                            // Nor out of a loop it runs in: `do { x = f(); }
                            // while (c); use(x)` calls f() every time round.
                            if (loops.cycles.count(def_node) &&
                                ReachesAvoiding(graph, def_node, use_node))
                                continue;
                            auto key = std::make_pair(def_node, use_node);
                            auto it = exits_avoiding.find(key);
                            if (it == exits_avoiding.end())
                                it = exits_avoiding
                                         .emplace(key, ExitsAvoiding(graph, def_node,
                                                                     use_node))
                                         .first;
                            if (it->second) continue;
                        }
                    }
                    if (!rhs_is_const && rhs &&
                        ReordersMemory(ins, i, var, rhs, loc, origins,
                                       stable_field))
                        continue;
                    if (rhs) {
                        if (!rhs_is_const) origins.emplace(rhs.get(), loc);
                        ins->replace(var, rhs);
                    }

                    EraseFirst(ud[ud_key], loc);
                    if (ud[ud_key].empty()) ud.erase(ud_key);

                    for (const auto& var2 : orig_ins->get_used_vars()) {
                        VarLocKey ud_v2_loc{var2, loc};
                        auto udo = ud.find(ud_v2_loc);
                        if (udo == ud.end()) continue;
                        auto old_ud = udo->second;
                        auto& ud_v2_i = ud[VarLocKey{var2, i}];
                        ud_v2_i.insert(ud_v2_i.end(), old_ud.begin(),
                                       old_ud.end());
                        ud.erase(udo);
                        for (int def_loc : old_ud) {
                            VarLocKey du_v2_dl{var2, def_loc};
                            auto& vec = du[du_v2_dl];
                            EraseFirst(vec, loc);
                            vec.push_back(i);
                        }
                    }
                    VarLocKey du_key{var, loc};
                    auto& new_du = du[du_key];
                    EraseFirst(new_du, i);
                    if (new_du.empty()) {
                        du.erase(du_key);
                        graph.remove_ins(loc);
                        change = true;
                    }
                }
            }
        }
    }
}

// Beyond-DAD — see dataflow.h. Re-type `<init>` results from the finalized base.
// Beyond-DAD (design §1 — allocation ground truth). Re-type a version whose
// value is a `new`/`<init>`/move-from-allocation result but which DAD typed
// non-reference (or a wrong reference for a single-def authoritative result).
// See docs/type-inference-design.md and the per-branch comments below.
static void FixAllocationResultTypes(Graph& graph) {
    auto is_ref = [](const std::string& t) {
        return !t.empty() && (t.front() == 'L' || t.front() == '[');
    };
    // The move-from-reference recovery below (`vDst = move vSrc`) is restricted
    // to vSrc being a freshly-ALLOCATED object (new-instance / new-array): the
    // allocation is unambiguously a reference, so a register that receives the
    // move IS that object, and recovering its type is sound. We deliberately do
    // NOT promote a move whose source is merely ref-TYPED (a method result, a
    // catch var, another move) — an adversarial expanded-sample review showed
    // that mistypes genuinely-conflated int/ref registers (DAD reuses one Dalvik
    // register for both), producing uncompilable Java (`String v = -1`,
    // `SolverVariable v = 6`, an `int` loop counter typed as a reference and
    // used in `arr[v]` / `v++`). Allocation sources carry no such ambiguity.
    // Pre-map each version to its single defining instruction (skip multi-def
    // versions — a conflated source is not a clean allocation).
    std::unordered_map<std::string, IRForm*> def_ins;
    std::unordered_set<std::string> multi_def;
    for (NodeBase* n : graph.nodes) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        for (auto& ins : bb->get_ins()) {
            if (!ins) continue;
            auto lid = ins->GetLhsId();
            if (!lid) continue;
            if (def_ins.count(*lid)) { multi_def.insert(*lid); continue; }
            def_ins[*lid] = ins.get();
        }
    }
    auto source_is_allocation = [&](IRForm* src) -> bool {
        if (!src) return false;
        const std::string sid = src->Vid();
        if (multi_def.count(sid)) return false;       // conflated source
        auto dit = def_ins.find(sid);
        if (dit == def_ins.end() || !dit->second) return false;
        auto srhs = dit->second->get_rhs();
        if (srhs.empty() || !srhs[0]) return false;
        return dynamic_cast<NewInstance*>(srhs[0].get()) ||
               dynamic_cast<NewArrayExpression*>(srhs[0].get());
    };

    for (NodeBase* n : graph.nodes) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        for (auto& ins : bb->get_ins()) {
            if (!ins) continue;
            auto rhs = ins->get_rhs();
            if (rhs.empty() || !rhs[0]) continue;
            auto lid = ins->GetLhsId();
            if (!lid) continue;
            // The constructed/allocated object's reference type. For an <init>
            // invoke get_type() returns the FINALIZED base (receiver) type; for
            // a direct new-instance / new-array the rhs's own type is the class
            // / array descriptor (static). All three define a register that can
            // only legally hold a reference, so a non-reference lhs is the bug.
            std::string bt;
            // `authoritative` — the result's type is DEFINITIONALLY the
            // constructed class (a direct new-instance / new-array, or an <init>
            // whose base resolves to the class). Such a result can be a WRONG
            // reference too, not just a mistyped primitive: register conflation
            // (e.g. the slot reused as a `catch (Throwable v)` variable) makes
            // split_variables type the <init> result `Throwable`, which
            // get_type()'s `!is_ref` gate below would leave untouched. For a
            // SINGLE-def authoritative result we override even a reference,
            // because the object IS exactly that class. A move source (PR#7,
            // below) is NOT authoritative in this sense — kept non-ref-only.
            bool authoritative = false;
            if (auto* inv = dynamic_cast<InvokeInstruction*>(rhs[0].get())) {
                if (inv->name() == "<init>") {
                    bt = inv->get_type();
                    // A `invoke-direct/range` <init> (InvokeRangeInstruction)
                    // carries no separate base, so get_type() falls back to its
                    // "V" rtype. The constructed object's type is the class —
                    // use cls() when get_type() isn't a reference.
                    if (!is_ref(bt)) bt = inv->cls();
                    authoritative = true;
                }
            } else if (dynamic_cast<NewInstance*>(rhs[0].get()) ||
                       dynamic_cast<NewArrayExpression*>(rhs[0].get())) {
                bt = rhs[0]->get_type();
                authoritative = true;
            } else if (rhs[0]->is_ident() && source_is_allocation(rhs[0].get())) {
                // `vDst = move vNew` where vNew is a fresh new-instance/new-array
                // (e.g. `new-instance v10` → `move-object v0, v10` →
                // `invoke-direct/range {v0..} <init>`). split_variables' move-
                // source ref-trust read a STALE primitive for vNew (its
                // reference version finalized in a LATER split iteration than
                // vDst), so it didn't trust it and vDst kept orig_type (int).
                // The source is an allocation → unambiguously a reference, so
                // recover its type now that all versions are final.
                if (is_ref(rhs[0]->get_type())) bt = rhs[0]->get_type();
            }
            if (!is_ref(bt)) continue;
            auto it = ins->var_map.find(*lid);
            if (it == ins->var_map.end() || !it->second) continue;
            const std::string cur = it->second->get_type();
            // Correct: (a) the classic non-reference result of `new` (int → ref),
            // OR (b) a SINGLE-def AUTHORITATIVE result whose current type is a
            // DIFFERENT reference — a conflation artifact (e.g. `Throwable` from a
            // reused catch slot). Multi-def is excluded: a conflated int/ref
            // register genuinely typed as a supertype merge must keep its type
            // (PR#7 regression lesson). A parameter, `this` among them, keeps the
            // type it is declared with: the allocation is a second value beside
            // the incoming one, and MaterializeReferenceParams makes a local of
            // the two when the declared type does not take it (dexllm#136).
            const bool fix =
                !dynamic_cast<Param*>(it->second.get()) &&
                (!is_ref(cur) ||
                 (authoritative && cur != bt && !multi_def.count(*lid)));
            if (fix) it->second->set_type(bt);
        }
    }

}

// Beyond-DAD (design §2/§3 — move-chain cascade/mirror, def-anchored +
// use-corroborated). Re-type a version whose declared type disagrees with its
// transitive ground-truth producers: a reference cascade artifact → its
// primitive (ref→prim), a primitive mistyped over a reference+null → the
// reference class (prim→ref mirror), or a too-narrow primitive → the def width.
// Two-phase classify-then-apply; every re-type is def-anchored and, where it
// could be ambiguous, use-corroborated. See docs/type-inference-design.md.
// dexllm#94 / #102 — is the value `vid` holds at instruction location `loc`
// ONE constant: exactly one def reaches that use, and its rhs is a Constant?
// RegisterPropagation then renders the literal there, so the use says nothing
// about the version's type (ART types a register per instruction). Shared by
// the narrow-integral dataflow (#94) and the `Z` propagation guard (#102).
static bool OnlyAConstantReaches(Graph& graph, const ChainMap* ud,
                                 const std::string& vid, int loc) {
    if (!ud) return false;
    auto it = ud->find(VarLocKey{vid, loc});
    if (it == ud->end() || it->second.size() != 1) return false;
    IRFormPtr d = graph.get_ins_from_loc(it->second[0]);
    if (!d) return false;
    auto r = d->get_rhs();
    return !r.empty() && r[0] && dynamic_cast<Constant*>(r[0].get());
}

static void InferCascadeTypes(
    Graph& graph, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const ChainMap* ud) {
    auto is_ref = [](const std::string& t) {
        return !t.empty() && (t.front() == 'L' || t.front() == '[');
    };
    // Beyond-DAD — re-type move-chain type CASCADE versions (dataflow.h).
    // A register reused across incompatible types leaves split versions typed by
    // the register's last write (DAD types every version from orig_var.type).
    // Where a version is currently a REFERENCE but its transitive GROUND-TRUTH
    // producers are all primitive/null (NO allocation / method-ref / field-ref /
    // cast / array anywhere in its def closure, resolving moves to their ultimate
    // source), the reference type is a cascade artifact — a move copied a stale
    // reference type off a sibling conflated register. Such a version is genuinely
    // a primitive (an obfuscator's 0/1 flag reusing an object register), so DAD /
    // our own last-write typing emits uncompilable `ArrayList v = 1;`. We re-type
    // it to its primitive descriptor. This is def-anchored + use-corroborated: we
    // ONLY re-type when there is no ground-truth reference AND the version is never
    // an object receiver (a `v.m()` use would prove it holds an object — in valid
    // Dalvik that implies a reference producer we must not have missed). A version
    // with BOTH a real allocation AND a real primitive forcer is a GENUINE merge
    // (needs a version split, not a re-type) and is left untouched — the narrow
    // splitting pass handles those. Regression-safe direction: we only make an
    // object-less version primitive, never the reverse (never re-introduces
    // `prim = new`), and the receiver guard prevents creating `prim.member`.
    // Vid → all defining instructions (multi included).
    std::unordered_map<std::string, std::vector<IRForm*>> defs_of;
    // Vids used AS AN OBJECT anywhere — a receiver of `v.m()`, the owner of a
    // field access `v.f` / `v.f = …`, etc. Such a version provably holds an
    // object, so it is never re-typed to a primitive (use corroboration —
    // guards against a missed reference producer creating `int v; v.f`).
    std::unordered_set<std::string> object_vids;
    // Vids used in an INTEGER context — an arithmetic operand, an array
    // index, or a unary operand (incl. a primitive cast). Such a version
    // provably holds a primitive, so the prim→ref MIRROR never re-types it
    // (use-corroboration symmetric to object_vids for the ref→prim cascade).
    std::unordered_set<std::string> int_use_vids;
    // Vids used where an INT is specifically REQUIRED and a wider primitive
    // is invalid: an array INDEX (`arr[v]`), a `switch` selector
    // (`switch(v)` — long/float/double are not switchable), or an array
    // CREATION size (`new int[v]`). These break a WIDENING re-type
    // (int→long/float/double) whereas ordinary arithmetic / comparison on a
    // wide value is fine, so the prim→wider branch guards on this narrower set
    // (not all `int_use_vids`).
    std::unordered_set<std::string> int_required_vids;
    // Vids used as the ARRAY BASE of an aget / aput / array-length — such a
    // version is provably an ARRAY (`arr[i]`, `arr.length` require an array
    // operand in valid Dalvik). Where DAD typed it a non-array (e.g. `Object`
    // from a conflation / a lost move-source array type), we re-type it to the
    // array type recovered from its def(s), so every array use becomes valid at
    // once (root-cause, vs a per-use `((T[]) v)` cast).
    std::unordered_set<std::string> array_use_vids;
    // Move-opcode ground truth (beyond-DAD): a vid used as the SOURCE of a
    // `move-object` provably holds a REFERENCE there; a vid used as the source of
    // a `move`/`move-wide` provably holds a PRIMITIVE there. These corroborate a
    // move-DEST re-type (below) AND, symmetrically, BLOCK it: a version whose def
    // is a plain move (→ prim) but which is ALSO a move-object source is a
    // GENUINE prim+ref conflation (no single type), so the guard leaves it.
    std::unordered_set<std::string> moveobj_src_vids;   // source of a move-object
    std::unordered_set<std::string> moveprim_src_vids;  // source of a move/-wide
    // `==`/`!=` ConditionalExpression operand pairs — resolved in a post-pass
    // (once defs_of is complete): if one operand is a nonzero int constant,
    // the other is proven a primitive and joins int_use_vids.
    std::vector<std::tuple<std::string, std::string, IRForm*>> eqne_pairs;
    // dexllm#86 / #102 — vids that land in a position whose DECLARED type is
    // `Z`: returned by a `Z` method (#86), passed at a `Z` parameter, stored
    // into a `Z` field, or stored by `aput-boolean` (#102). A use-bound BOOLEAN
    // source, kept SEPARATE from the reference machinery below (`arg_type` /
    // `store_type`, which `record` gates on `is_ref`) because the two need
    // OPPOSITE soundness arguments — see the `Z` branch in the classification
    // loop. These are the same positions `ConstantAt` (instruction.h) types an
    // untyped CONSTANT at; this set is the same fact for a VARIABLE.
    std::unordered_set<std::string> bool_use_vids;
    // dexllm#86 — vids used where a NON-BOOLEAN PRIMITIVE is required: an invoke
    // argument at an `I`/`J`/`F`/`D`/`B`/`S`/`C` parameter, the value stored by
    // an `iput`/`sput` into such a field, and the value stored by a non-boolean
    // `aput`. `int_use_vids` covers arithmetic, ordered comparison and array
    // INDEXING and does NOT reach any of these — `note_obj` records an invoke
    // argument only when the parameter is a reference, and `record` drops a
    // non-reference field type on its first line — so a version used ONLY this
    // way looked unconstrained. **An adversarial review found that on unmodified
    // corpus input**: `AppCompatReceiveContentHelper`'s flag is `return`ed from a
    // `Z` method AND passed to `Builder.setFlags(I)`, so re-typing it turned
    // valid Java into `setFlags(boolean)`.
    //
    // A SEPARATE set, not a widening of `int_use_vids`, because that one is read
    // by the cascade / mirror / prim→WIDER branches: widening it would change
    // their verdicts and need their own a/b. This set is consulted by the `Z`
    // branch and its propagation and by nothing else.
    //
    // `Z` is excluded on purpose — passing a boolean at a `Z` parameter or
    // storing it into a `Z` field is exactly correct and must not block.
    std::unordered_set<std::string> prim_use_vids;
    auto is_prim_nonbool = [](const std::string& t) {
        return t.size() == 1 &&
               std::string("IJBSCFD").find(t[0]) != std::string::npos;
    };
    // dexllm#94 — WHERE each int-required / non-boolean-primitive use is: the
    // instruction, so the narrow-integral pass can ask what VALUE reaches that
    // one use (a lone constant there says nothing about the version's type).
    // Filled by the same inserts that fill the two sets, so the rule for what
    // counts as such a use stays in one place.
    IRForm* cur_ins = nullptr;
    std::unordered_map<std::string, std::vector<IRForm*>> num_pos;
    // dexllm#102 — the same for an `int_use_vids` use (arithmetic, ordered
    // comparison, index, `== <nonzero>`), so the `Z` branch can ask, as #94's
    // `z_pos` does, whether a numeric use is reached by anything but a lone
    // constant. Every insert into the three numeric-use sets records a position.
    std::unordered_map<std::string, std::vector<IRForm*>> int_pos;
    auto add_req = [&](const std::string& v) {
        int_required_vids.insert(v);
        if (!v.empty() && cur_ins) num_pos[v].push_back(cur_ins);
    };
    auto add_prim = [&](const std::string& v) {
        prim_use_vids.insert(v);
        if (!v.empty() && cur_ins) num_pos[v].push_back(cur_ins);
    };
    // USE-BOUND reference type (design §3): vid → the reference type a USE pins
    // on it. Unlike `object_vids` (a boolean object-use flag) this carries the
    // TYPE, so a primitive-typed version with NO genuine primitive producer (its
    // reference nature hidden in a conflated register, present only in the USE)
    // can be re-typed to the use's reference type — the v4 = p10(Function1)
    // shape. Sources (all `type(v) <: T` in verified Dalvik, so the def-derived
    // allocation would satisfy them — here we use them to TYPE a def-less
    // conflated version): a REFERENCE ARGUMENT (`f(…, v, …)` → paramType), a
    // FIELD STORE (`obj.f = v` / `Cls.f = v` → the field type), and a THROW
    // (`throw v` → Throwable). `ref_use_conflict` holds vids pinned at ≥2
    // DIFFERENT types (kept exact-match-conservative: skip on disagreement
    // rather than compute a least-upper-bound). A RETURN is a source too
    // (Phase 2c — `ret_type` is threaded in from the method meta), but only
    // for a REFERENCE return type: `record` drops everything else, which is
    // why a `Z` return needs the separate channel below (dexllm#86).
    // ARRAY-STORE is still NOT a source — the element type needs the array's
    // own type (deferred, design §3 residual).
    // Two TIERS, so a lower-priority source can never disable a higher one by
    // introducing a spurious conflict. PRIMARY = a reference ARGUMENT (a param
    // type is exact and reliable). FALLBACK = a field store / throw (used only
    // when no ref-arg pins the vid). A conflict WITHIN a tier (two different
    // types) skips THAT tier; the primary always wins over the fallback (which
    // preserves every ref-arg re-type exactly — a field store to an unrelated
    // type does not revert it, matching the pre-extension committed behaviour).
    std::unordered_map<std::string, std::string> arg_type, store_type;
    std::unordered_set<std::string> arg_conflict, store_conflict;
    auto record = [&](std::unordered_map<std::string, std::string>& m,
                      std::unordered_set<std::string>& c,
                      const std::string& vid, const std::string& t) {
        if (vid.empty() || !is_ref(t)) return;
        object_vids.insert(vid);
        auto it = m.find(vid);
        if (it == m.end()) m[vid] = t;
        else if (it->second != t) c.insert(vid);
    };
    auto note_ref_arg = [&](const std::string& vid, const std::string& t) {
        record(arg_type, arg_conflict, vid, t);
    };
    auto note_ref_store = [&](const std::string& vid, const std::string& t) {
        record(store_type, store_conflict, vid, t);
    };
    // Resolve the use-bound reference type for a vid: the primary (ref-arg) if
    // present and unconflicted; else the fallback (field-store/throw) if present
    // and unconflicted; else empty (no re-type). A PRESENT-but-CONFLICTED
    // primary returns EMPTY — it does NOT descend to the fallback: a vid passed
    // at two DIFFERENT ref-param types is a genuine least-upper-bound case no
    // exact-match tier can satisfy, and the store/throw type is not more
    // trustworthy than the arg types it disagrees with — descending could
    // re-type to a type incompatible with the arg uses (`Runnable v` passed at
    // `m(List v)`; adversarial + correctness review converged on this). So a
    // conflicted primary is left as DAD's type (no-worse), not guessed.
    auto ref_use_type = [&](const std::string& vid) -> std::string {
        auto a = arg_type.find(vid);
        if (a != arg_type.end())
            return arg_conflict.count(vid) ? std::string{} : a->second;
        auto s = store_type.find(vid);
        if (s != store_type.end() && !store_conflict.count(vid)) return s->second;
        return {};
    };
    auto note_obj = [&](IRForm* f) {
        if (auto* inv = dynamic_cast<InvokeInstruction*>(f)) {
            if (!inv->base().empty()) object_vids.insert(inv->base());
            // A value passed at a REFERENCE parameter position is provably a
            // reference in valid Dalvik (you cannot pass an int where a `Lcls;`/
            // array param is declared), so it corroborates the object type — the
            // mirror re-types a `prim v` used ONLY as `m(v)` at a ref-arg (e.g.
            // `int v3 = findViewById(); removeView(v3)` → `View v3`), and the
            // ref→prim cascade conservatively skips it. args↔ptype are 1:1
            // (ParseParamsType); a size mismatch (varargs edge) is skipped.
            const auto& a = inv->args();
            const auto& pt = inv->ptype();
            if (a.size() == pt.size())
                for (size_t i = 0; i < a.size(); ++i) {
                    if (a[i].empty()) continue;
                    if (is_ref(pt[i])) note_ref_arg(a[i], pt[i]);
                    // dexllm#86 — a NON-BOOLEAN primitive parameter position.
                    else if (is_prim_nonbool(pt[i])) add_prim(a[i]);
                    // dexllm#102 — a `Z` parameter position.
                    else if (pt[i] == "Z") bool_use_vids.insert(a[i]);
                }
        } else if (auto* ie = dynamic_cast<InstanceExpression*>(f)) {
            if (!ie->arg_id().empty()) object_vids.insert(ie->arg_id());
        } else if (auto* ii = dynamic_cast<InstanceInstruction*>(f)) {
            // iput `obj.field = rhs`: the OWNER is an object; the STORED value is
            // pinned (fallback tier) to the field's declared type (atype).
            if (!ii->lhs_id().empty()) object_vids.insert(ii->lhs_id());
            note_ref_store(ii->rhs_id(), ii->atype());
            if (!ii->rhs_id().empty() && is_prim_nonbool(ii->atype()))
                add_prim(ii->rhs_id());   // dexllm#86
            if (!ii->rhs_id().empty() && ii->atype() == "Z")
                bool_use_vids.insert(ii->rhs_id());   // dexllm#102
        } else if (auto* si = dynamic_cast<StaticInstruction*>(f)) {
            // sput `Cls.field = rhs`: the stored value is pinned to the field type.
            note_ref_store(si->rhs_id(), si->ftype());
            if (!si->rhs_id().empty() && is_prim_nonbool(si->ftype()))
                add_prim(si->rhs_id());   // dexllm#86
            if (!si->rhs_id().empty() && si->ftype() == "Z")
                bool_use_vids.insert(si->rhs_id());   // dexllm#102
        } else if (auto* te = dynamic_cast<ThrowExpression*>(f)) {
            // `throw v`: v is a Throwable in verified Dalvik (only a reference is
            // throwable). Cast to ThrowExpression SPECIFICALLY — a sibling
            // RefExpression (MoveExceptionExpression) carries its ref as a catch
            // DEF, not a use, so a generic RefExpression branch would misread it.
            note_ref_store(te->ref_id(), "Ljava/lang/Throwable;");
        } else if (auto* ret = dynamic_cast<ReturnInstruction*>(f)) {
            // `return v`: v is assignment-compatible with the method's declared
            // return type, so a REFERENCE return type pins v as that reference
            // (fallback tier — a return type can be a supertype of the value, so
            // a more specific ref-arg use wins). `ret_type` is the Dalvik
            // descriptor threaded in from the method meta.
            if (ret->arg()) {
                note_ref_store(*ret->arg(), ret_type);
                // dexllm#86 — `record` above keeps only a REFERENCE type, so a
                // `Z` return type was dropped and the returned flag kept DAD's
                // `int`, giving the uncompilable `boolean m(){ int v=1; …
                // return v; }`. Record it on its own channel; the branch that
                // consumes it carries the boolean-specific proof.
                if (ret_type == "Z" && !ret->arg()->empty())
                    bool_use_vids.insert(*ret->arg());
                // dexllm#102 review — and a NUMBER return type is a numeric
                // position, as #94's `z_pos` already says: once a `Z` parameter
                // seeds a flag, `boolean v … return v;` in an `int` method is
                // the same invalid Java the `Z` return fixed in reverse.
                else if (is_prim_nonbool(ret_type) && !ret->arg()->empty())
                    add_prim(*ret->arg());
            }
        }
    };
    auto note_int = [&](IRForm* f) {
        auto add = [&](const std::string& v) {
            if (v.empty()) return;
            int_use_vids.insert(v);
            if (cur_ins) int_pos[v].push_back(cur_ins);   // dexllm#102
        };
        // A UnaryExpression covers CastExpression (a prim cast); a reference
        // check-cast is a separate CheckCastExpression, so this stays int.
        if (auto* be = dynamic_cast<BinaryExpression*>(f)) {
            // `instanceof` is lowered to a BinaryExpression whose arg1 is the
            // tested OBJECT (a reference), not an integer — exclude it so a
            // `v instanceof T` use does not falsely corroborate an int type.
            if (be->op() != "instanceof") {
                add(be->arg1_id()); add(be->arg2_id());
            }
        } else if (auto* ue = dynamic_cast<UnaryExpression*>(f)) {
            add(ue->arg_id());
        } else if (auto* al = dynamic_cast<ArrayLoadExpression*>(f)) {
            add(al->idx_id());
            if (!al->idx_id().empty())
                add_req(al->idx_id());
        } else if (auto* as = dynamic_cast<ArrayStoreInstruction*>(f)) {
            add(as->index_id());
            if (!as->index_id().empty())
                add_req(as->index_id());
            // dexllm#86 — the STORED VALUE, which the index rule above does not
            // touch. An ArrayStoreInstruction carries the opcode's CATEGORY
            // marker as its type: "" (aput, int/float), "W", "B", "C", "S" are
            // non-boolean primitives; "Z" is a boolean array (correct, skip) and
            // "O" is an object (a different guard's business).
            if (!as->rhs_id().empty()) {
                const std::string& m = as->get_type();
                if (m.empty() || m == "W" || m == "B" || m == "C" || m == "S")
                    add_prim(as->rhs_id());
                else if (m == "Z") bool_use_vids.insert(as->rhs_id());  // #102
            }
        } else if (auto* fa = dynamic_cast<FilledArrayExpression*>(f)) {
            // dexllm#86 — `new int[]{v, …}`.  Each ELEMENT sits at the array's
            // element type, which is the FOURTH int-requiring position and the
            // one a delta review found still open after the other three were
            // closed: `new int[]{boolean}` does not compile, and javac + d8
            // produce the shape without any crafting (`sink(new int[]{ b ? 1 :
            // 0 })` folds the ternary onto the flag's own register).  A
            // `FilledArrayExpression` carries the ARRAY descriptor as its type,
            // so the element type is what follows the '['.
            //
            // The `/range` form is covered too since dexllm#97: before it,
            // `FilledNewArrayRange` handed the expression only the two range
            // bounds, so the middle elements were not in the IR at all.
            const std::string& at = fa->get_type();
            if (at.size() >= 2 && at[0] == '[' &&
                is_prim_nonbool(at.substr(1)))
                for (const std::string& e : fa->args())
                    if (!e.empty()) add_prim(e);
        } else if (auto* na = dynamic_cast<NewArrayExpression*>(f)) {
            // `new int[v]` — the CREATION size must be an int (a widened
            // long/float/double there is invalid). (The def-side new-array
            // itself is a reference producer, handled elsewhere; here we only
            // record its SIZE operand as an int-required use.)
            if (!na->size_id().empty())
                add_req(na->size_id());
        } else if (auto* sw = dynamic_cast<SwitchExpression*>(f)) {
            // `switch(v)` — the selector must be char/byte/short/int (never
            // long/float/double), so a widened selector is invalid Java.
            if (!sw->src_id().empty())
                add_req(sw->src_id());
        } else if (auto* cz = dynamic_cast<ConditionalZExpression*>(f)) {
            // vs-ZERO comparisons (if-ltz/lez/gtz/gez → `<`/`<=`/`>`/`>=`)
            // require a numeric operand; if-eqz/nez (`==`/`!=`) are the
            // reference null-check, so only the ordered ops prove an int use.
            const std::string& op = cz->op();
            if (op == "<" || op == "<=" || op == ">" || op == ">=") {
                add(cz->arg_id());
            }
        } else if (auto* ce = dynamic_cast<ConditionalExpression*>(f)) {
            // ORDERED comparisons (`<`/`<=`/`>`/`>=`) require numeric
            // operands; `==`/`!=` also work on references (object identity /
            // null check), so only the ordered ops prove an integer use here.
            const std::string& op = ce->op();
            if (op == "<" || op == "<=" || op == ">" || op == ">=") {
                add(ce->arg1_id()); add(ce->arg2_id());
            } else if (op == "==" || op == "!=") {
                // `v == <nonzero int const>` DOES prove v is a primitive (a
                // reference is `==` only to null or another reference, never a
                // nonzero literal). We cannot check the sibling's def here
                // (defs_of is still being built) — defer to a post-pass.
                eqne_pairs.emplace_back(ce->arg1_id(), ce->arg2_id(), cur_ins);
            }
        }
    };
    for (NodeBase* n : graph.nodes) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        for (auto& ins : bb->get_ins()) {
            if (!ins) continue;
            cur_ins = ins.get();
            auto lid = ins->GetLhsId();
            if (lid) defs_of[*lid].push_back(ins.get());
            note_obj(ins.get());
            note_int(ins.get());
            auto note_arr = [&](IRForm* f) {
                if (auto* al = dynamic_cast<ArrayLoadExpression*>(f)) {
                    if (!al->array_id().empty())
                        array_use_vids.insert(al->array_id());
                } else if (auto* as = dynamic_cast<ArrayStoreInstruction*>(f)) {
                    if (!as->array_id().empty())
                        array_use_vids.insert(as->array_id());
                } else if (auto* aln = dynamic_cast<ArrayLengthExpression*>(f)) {
                    if (!aln->array_id().empty())
                        array_use_vids.insert(aln->array_id());
                }
            };
            note_arr(ins.get());
            // Move-opcode ground truth: record the SOURCE vid by kind. A
            // MoveResultExpression is a MoveExpression subclass but carries
            // MoveKind::Unknown, so it is naturally excluded.
            if (auto* mv = dynamic_cast<MoveExpression*>(ins.get())) {
                switch (mv->move_kind()) {
                    case MoveKind::Object:
                        if (!mv->rhs_id().empty())
                            moveobj_src_vids.insert(mv->rhs_id());
                        break;
                    case MoveKind::Plain:
                    case MoveKind::Wide:
                        if (!mv->rhs_id().empty())
                            moveprim_src_vids.insert(mv->rhs_id());
                        break;
                    default: break;
                }
            }
            auto rhs = ins->get_rhs();
            if (!rhs.empty() && rhs[0]) { note_obj(rhs[0].get());
                note_int(rhs[0].get()); note_arr(rhs[0].get()); }
        }
    }

    // dexllm#88 — USE-BOUND float/double typing. Dalvik constants are UNTYPED:
    // `const/high16 v, #0x3f800000` is how a `1.0f` is written, and every
    // `const*` builds an INT-typed Constant, so a register reused for a float
    // value and an int one keeps DAD's last-write `int` and the Java view
    // declares — and returns — the raw IEEE-754 bits (`int v = 1065353216;
    // return v;` in a `float` method; the return WIDENS it to 1.06535322E9f, a
    // wrong VALUE, not merely a wrong type).
    //
    // A float/double USE is the proof, exactly as a reference argument is for
    // the use-bound reference branch and a `Z` return is for dexllm#86: in
    // verified Dalvik an operand of `add-float` / `cmpl-float` / `float-to-int`,
    // the value of `return` in an `F` method, an argument at an `F` parameter
    // and a value stored into an `F` field all REQUIRE a float in that register.
    //
    // `fp_use`  vid → the width ("F"/"D") a use pins; `fp_conflict` holds a vid
    //           pinned at BOTH widths (left alone — no single type).
    // `nonfp_use` every OTHER use position. Recorded PER POSITION for the
    //           classes `scan` knows (every operand of those goes through `pin`,
    //           which files a non-W width as non-float), and FAIL-CLOSED for every
    //           other class: a used var not pinned anywhere in the instruction is
    //           non-float. Per position matters — one register can fill a float
    //           AND an int position of ONE instruction (`aput v0, arr, v0` into a
    //           `float[]`, `sinkFI(v0, v0)`), and a per-instruction set saw only
    //           the float one (a review constructed both).
    //           A MOVE is not a use of either kind; the value is the same on both
    //           sides, so the MOVE RULE below makes both sides of every move end
    //           the same width. `nonfp_prim` is the subset of `nonfp_use` that
    //           needs a NON-reference value (an int operand, an `I` argument, an
    //           index, …, and every fail-closed position) — the one exception
    //           of that rule reads it.
    std::unordered_map<std::string, std::string> fp_use;
    std::unordered_set<std::string> fp_conflict, nonfp_use, nonfp_prim;
    std::vector<std::pair<std::string, std::string>> fp_moves;  // (dst, src)
    // (operand, result) of a float/double ARITHMETIC def — `v2 = (- v0)`. The
    // rendered expression takes its type from the operands, so this carries
    // the width exactly as a move does (see the move rule)
    std::vector<std::pair<std::string, std::string>> fp_arith;
    {
        auto is_fp = [](const std::string& t) { return t == "F" || t == "D"; };
        for (NodeBase* n : graph.nodes) {
            auto* bb = dynamic_cast<BasicBlock*>(n);
            if (!bb) continue;
            for (auto& ins : bb->get_ins()) {
                if (!ins) continue;
                if (auto* mv = dynamic_cast<MoveExpression*>(ins.get())) {
                    // a MoveResultExpression is a MoveExpression too, but its
                    // source is an invoke temporary, not a register version
                    auto l = mv->GetLhsId();
                    if (l && !mv->rhs_id().empty() &&
                        !dynamic_cast<MoveResultExpression*>(mv))
                        fp_moves.emplace_back(*l, mv->rhs_id());
                    continue;
                }
                std::unordered_map<std::string, std::string> here;
                std::unordered_set<std::string> nonfp_here, prim_here;
                auto is_reft = [](const std::string& t) {
                    return !t.empty() && (t[0] == 'L' || t[0] == '[');
                };
                // `w` is the width the POSITION requires: "F"/"D" pins, a
                // reference descriptor (or "L") is a reference position, and
                // anything else — a primitive, or "" for unknown — is primitive
                auto pin = [&](const std::string& v, const std::string& w) {
                    if (v.empty()) return;
                    if (!is_fp(w)) {
                        nonfp_here.insert(v);
                        if (!is_reft(w)) prim_here.insert(v);
                        return;
                    }
                    auto [it, fresh] = here.emplace(v, w);
                    if (!fresh && it->second != w) fp_conflict.insert(v);
                };
                auto scan = [&](IRForm* f) {
                    if (!f) return;
                    if (auto* be = dynamic_cast<BinaryExpression*>(f)) {
                        // `type` is the OPERATION's width (cmp-float carries
                        // "F"); a lit op is always "I".
                        if (be->op() == "instanceof") {
                            pin(be->arg1_id(), "L");
                            pin(be->arg2_id(), "L");
                        } else {
                            pin(be->arg1_id(), be->type);
                            pin(be->arg2_id(), be->type);
                        }
                    } else if (auto* ce = dynamic_cast<CastExpression*>(f)) {
                        pin(ce->arg_id(), ce->src_type());
                    } else if (auto* ue = dynamic_cast<UnaryExpression*>(f)) {
                        // `get_type()` returns the ARG's type (DAD); the
                        // operation's own width is the stored `type`.
                        pin(ue->arg_id(), ue->type);
                    } else if (auto* ret = dynamic_cast<ReturnInstruction*>(f)) {
                        if (ret->arg()) pin(*ret->arg(), ret_type);
                    } else if (auto* inv = dynamic_cast<InvokeInstruction*>(f)) {
                        const auto& a = inv->args();
                        const auto& pt = inv->ptype();
                        for (size_t i = 0; i < a.size(); ++i)
                            pin(a[i], a.size() == pt.size() ? pt[i] : std::string{});
                        pin(inv->base(), "L");
                    } else if (auto* ii = dynamic_cast<InstanceInstruction*>(f)) {
                        pin(ii->rhs_id(), ii->atype());
                        pin(ii->lhs_id(), "L");
                    } else if (auto* si = dynamic_cast<StaticInstruction*>(f)) {
                        pin(si->rhs_id(), si->ftype());
                    } else if (auto* as = dynamic_cast<ArrayStoreInstruction*>(f)) {
                        // `aput` / `aput-wide` carry only a category marker
                        // ("" = int-or-float, "W" = long-or-double), so the
                        // element width comes from the ARRAY's type.
                        auto it = as->var_map.find(as->array_id());
                        const std::string at = (it != as->var_map.end() &&
                                                it->second)
                                                   ? it->second->get_type() : "";
                        const std::string& m = as->get_type();
                        const bool fpe =
                            (m.empty() && at == "[F") || (m == "W" && at == "[D");
                        // the element width when known; aput-object ("O") is a
                        // reference position, any other marker primitive
                        pin(as->rhs_id(), fpe ? at.substr(1)
                                              : (m == "O" ? std::string{"L"}
                                                          : std::string{}));
                        pin(as->array_id(), "L");
                        pin(as->index_id(), "I");
                    }
                };
                scan(ins.get());
                auto rhs = ins->get_rhs();
                if (!rhs.empty() && rhs[0]) scan(rhs[0].get());
                if (auto res = ins->GetLhsId(); res && !rhs.empty() && rhs[0]) {
                    IRForm* r = rhs[0].get();
                    if (!dynamic_cast<BinaryCompExpression*>(r) &&
                        !dynamic_cast<CastExpression*>(r)) {
                        if (auto* be = dynamic_cast<BinaryExpression*>(r)) {
                            if (is_fp(be->type) && be->op() != "instanceof") {
                                if (!be->arg1_id().empty())
                                    fp_arith.emplace_back(be->arg1_id(), *res);
                                if (!be->arg2_id().empty())
                                    fp_arith.emplace_back(be->arg2_id(), *res);
                            }
                        } else if (auto* ue = dynamic_cast<UnaryExpression*>(r)) {
                            if (is_fp(ue->type) && !ue->arg_id().empty())
                                fp_arith.emplace_back(ue->arg_id(), *res);
                        }
                    }
                }
                for (auto& [v, w] : here) {
                    auto it = fp_use.find(v);
                    if (it == fp_use.end()) fp_use.emplace(v, w);
                    else if (it->second != w) fp_conflict.insert(v);
                }
                // fail-closed: a used var no `scan` position accounts for is
                // a non-float use of unknown kind, so treated as primitive
                for (const std::string& v : ins->get_used_vars())
                    if (!here.count(v) && !nonfp_here.count(v)) {
                        nonfp_use.insert(v);
                        nonfp_prim.insert(v);
                    }
                nonfp_use.insert(nonfp_here.begin(), nonfp_here.end());
                nonfp_prim.insert(prim_here.begin(), prim_here.end());
            }
        }
    }
    auto is_prim_desc = [](const std::string& t) {
        return t.size() == 1 &&
               std::string("IJZBSCFD").find(t[0]) != std::string::npos;
    };
    // POST-PASS: `v == <nonzero int const>` / `v != <nonzero>` proves v is a
    // primitive (a reference compares `==` only to null or another reference,
    // never to a nonzero literal). eq/ne were excluded from int_use above
    // because `== null` (const 0) is a valid null check; here we add the
    // operand whose SIBLING resolves to a NONZERO integer constant.
    // NOTE: this runs pre-RegisterPropagation (this pass precedes
    // register_propagation in decompile.cpp), so the compared constant is
    // still a distinct `const` def in defs_of and the operand is still its
    // register vid. If that order ever changed, this would silently no-op
    // (the inlined-const vid absent from defs_of) — a safe failure.
    auto is_nonzero_int_const = [&](const std::string& v) -> bool {
        if (v.empty()) return false;
        auto it = defs_of.find(v);
        if (it == defs_of.end()) return false;
        // PATH-ROBUSTNESS (adversarial-review): trust `v == <const>` as an
        // integer proof for the SIBLING only when `v` is UNAMBIGUOUSLY a
        // primitive — no reference def anywhere in its def set. A genuinely
        // int/ref-conflated `v` (a nonzero-int def on one arm, a reference def
        // on another) would path-insensitively mark its reference-arm
        // comparison partner as int-used and wrongly veto that partner's
        // prim→ref mirror (`int v = someObject()`). Requiring no reference def
        // makes the proof path-independent.
        bool has_nonzero = false;
        for (IRForm* d : it->second) {
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) continue;
            if (is_ref(dr[0]->get_type())) return false;  // conflated → refuse
            auto* c = dynamic_cast<Constant*>(dr[0].get());
            if (c && is_prim_desc(c->get_type()) && c->get_int_value() != 0)
                has_nonzero = true;
        }
        return has_nonzero;
    };
    for (auto& [a, b, at] : eqne_pairs) {
        if (!a.empty() && is_nonzero_int_const(b)) {
            int_use_vids.insert(a);
            if (at) int_pos[a].push_back(at);
        }
        if (!b.empty() && is_nonzero_int_const(a)) {
            int_use_vids.insert(b);
            if (at) int_pos[b].push_back(at);
        }
    }

    // Ground-truth of a def's rhs: 'R' ref producer, 'P' prim forcer,
    // 'N' null/zero-neutral, 'U' unknown, 'M' unresolved-move (cycle).
    // SAFETY-FIRST: 'P' only when the producer's OWN type is a genuine
    // primitive descriptor (or a structural const-nonzero / arithmetic);
    // 'R' whenever the type is a reference; everything else 'U'/'M'/'N'.
    // This guarantees a real object is NEVER mislabeled prim (the regression
    // direction — re-typing an object to int would reintroduce `prim=new`).
    // `type_out` receives the resolved concrete DESCRIPTOR of whatever the
    // producer is — the primitive width ('I'/'J'/…) when 'P' (so a long
    // cascade is not narrowed to `int v = <huge>`), or the reference
    // descriptor ('L…;'/'[…') when 'R' (so a mirror re-type below knows the
    // exact class). Set for BOTH 'P' and 'R'.
    // An UNAMBIGUOUS reference producer — a value that is definitionally an
    // object regardless of a possibly-corrupt declared type. Shared by `gt`
    // (→ 'R') and `resolve_prim_width` (→ "", no primitive width).
    auto is_alloc_producer = [](IRForm* r) {
        return dynamic_cast<NewInstance*>(r) ||
               dynamic_cast<NewArrayExpression*>(r) ||
               dynamic_cast<FilledArrayExpression*>(r) ||
               dynamic_cast<MoveExceptionExpression*>(r) ||
               dynamic_cast<CheckCastExpression*>(r);
    };
    // Work budget for gt(). The per-path DFS-stack backtracking below (needed so
    // a move-DIAMOND is not mistaken for a cycle) means a diamond's two arms are
    // RE-EXPLORED rather than short-circuited (the old shared-`seen`, never
    // popped, returned 'M' on the second arm), so a crafted chain of N nested
    // move-diamonds could drive O(2^N) gt() calls — an uncatchable CPU-spin hang on
    // machine-generated / lenient-load bytecode (adversarial-review finding, same
    // family as the emit-walk and ShortCircuitStruct hangs the project caps). Cap
    // the total gt() calls per pass; on exhaustion gt() returns 'U' — the
    // CONSERVATIVE verdict (blocks re-typing, never a wrong type), so the only
    // effect is that a pathological method's versions are left at DAD's type. The
    // budget is far above any natural method (verified 0 output change vs uncapped
    // on the bundled + obfuscated corpus), so it bites ONLY crafted input.
    size_t gt_budget = 2'000'000;
    std::function<char(IRForm*, std::set<std::string>&, std::string&)> gt =
        [&](IRForm* rhsv, std::set<std::string>& seen,
            std::string& type_out) -> char {
        if (gt_budget == 0) return 'U';  // work cap → conservative bail
        --gt_budget;
        if (!rhsv) return 'U';
        if (rhsv->is_ident()) {  // move — resolve source transitively
            const std::string sid = rhsv->Vid();
            if (seen.count(sid)) return 'M';
            seen.insert(sid);
            // BACKTRACK sid on every exit of this frame, so `seen` is a proper
            // DFS ancestor STACK: a sibling move path starts from the same set
            // this frame did (per-path cycle detection) — WITHOUT the O(depth)
            // copy a naive per-sibling `seen` clone needs (which turned a deep
            // linear move chain into O(N^2)). A move-DIAMOND's two arms are then
            // re-explored (a node is only 'M' when it is a LIVE ancestor on the
            // current path, not merely visited-and-popped by an earlier arm); the
            // resulting O(2^N) re-exploration on a crafted diamond chain is bounded
            // by the gt_budget cap above (adversarial-review finding).
            struct Pop { std::set<std::string>& s; const std::string& k;
                         ~Pop() { s.erase(k); } } pop_{seen, sid};
            auto dit = defs_of.find(sid);
            if (dit == defs_of.end()) {  // param/no def — declared type
                const std::string t = rhsv->get_type();
                if (is_ref(t)) { type_out = t; return 'R'; }
                if (is_prim_desc(t)) { type_out = t; return 'P'; }
                return 'U';
            }
            // Aggregate ALL sibling defs — do NOT short-circuit on the first
            // 'R'. A conflated move source holding BOTH a reference and a
            // primitive (an obfuscator reusing one register for an int arg
            // AND a String) must report as AMBIGUOUS ('U'), not pure-
            // reference: the earlier short-circuit-on-'R' had INVERTED safety
            // polarity for the prim→ref mirror — it swallowed the primitive
            // sibling, so a genuine int/ref merge looked like `has_ref &&
            // !has_prim` and the mirror re-typed a real `int` to a reference
            // (adversarial-review finding: `int v6` → `String v6; v6 <= null;
            // v6 - 1`). Precedence: MIXED (R && P) or any unknown/cycle → 'U'
            // (blocks either direction); else all-reference → 'R'; else
            // all-primitive → 'P'; else null-neutral → 'N'.
            bool sib_r = false, sib_p = false, sib_u = false, sib_any = false;
            std::string ref_seen, prim_seen;
            for (IRForm* d : dit->second) {
                auto dr = d->get_rhs();
                if (dr.empty() || !dr[0]) { sib_u = true; sib_any = true;
                    continue; }
                std::string ct;
                // Shared `seen` as a backtracked DFS stack (each recursive frame
                // pops its own id, above): a DIAMOND's second arm sees the first
                // arm's nodes already POPPED, so it is not mistaken for a cycle —
                // only a genuine back-edge to a LIVE ancestor returns 'M'. (A
                // spurious 'M' here would, with 'M' now neutral, HIDE a reference
                // reached only on that arm.)
                char c = gt(dr[0].get(), seen, ct);
                if (c == 'R') { sib_r = true; sib_any = true;
                    if (ref_seen.empty()) ref_seen = ct; }
                else if (c == 'P') { sib_p = true; sib_any = true;
                    if (prim_seen.empty()) prim_seen = ct; }
                else if (c == 'U') { sib_u = true; sib_any = true; }
                else if (c == 'N') sib_any = true;
                // 'M' (a genuine cycle back-edge on this path) carries NO new
                // ground truth: it targets an ANCESTOR frame (the `sid` already
                // in `seen`) that OWNS the cycle member's real defs and resolves
                // its type there — this back-edge frame merely defers to it. A
                // reference entering the cycle does so via some member's non-move
                // def, which that ancestor frame aggregates and reports 'R' on its
                // FIRST visit (a back-edge never re-reads it), so a reference can
                // never be hidden. Hence NEUTRAL, not blocking. A pure move-cycle
                // with no ground producer falls to the !sib_any guard below.
            }
            if (sib_u || (sib_r && sib_p)) return 'U';  // ambiguous → block
            if (sib_r) { if (type_out.empty()) type_out = ref_seen;
                return 'R'; }
            if (sib_p) { if (type_out.empty()) type_out = prim_seen;
                return 'P'; }
            if (!sib_any) return 'U';  // pure move-cycle, no ground → undetermined
            return 'N';
        }
        // Unambiguous reference producers.
        if (is_alloc_producer(rhsv)) {
            // An allocation is definitionally a reference; only set the
            // descriptor when it is actually one (a corrupt/empty type under
            // lenient load leaves type_out empty → the mirror's is_ref gate
            // then skips, consistent with the other 'R' branches).
            const std::string t = rhsv->get_type();
            if (is_ref(t)) type_out = t;
            return 'R';
        }
        if (auto* c = dynamic_cast<Constant*>(rhsv)) {
            if (is_ref(c->get_type())) {                 // const-class/string
                type_out = c->get_type(); return 'R'; }
            if (c->get_int_value() == 0) return 'N';     // 0 = null-neutral
            type_out = is_prim_desc(c->get_type()) ? c->get_type() : "I";
            return 'P';
        }
        // Structural primitives (arithmetic / length / comparison / prim
        // cast) — but a ref-typed result still wins as 'R' (never mislabel).
        if (dynamic_cast<BinaryExpression*>(rhsv) ||
            dynamic_cast<UnaryExpression*>(rhsv) ||
            dynamic_cast<ArrayLengthExpression*>(rhsv)) {
            const std::string t = rhsv->get_type();
            if (is_ref(t)) { type_out = t; return 'R'; }
            type_out = is_prim_desc(t) ? t : "I";
            return 'P';
        }
        // Everything else (invoke, field-get, array-load, …): type-driven.
        // An empty type is UNKNOWN, not primitive — a corrupted-type
        // reference producer (e.g. aget-object off a mistyped array) must
        // NOT read as primitive, or the version could be wrongly re-typed.
        const std::string t = rhsv->get_type();
        if (is_ref(t)) { type_out = t; return 'R'; }
        if (is_prim_desc(t)) { type_out = t; return 'P'; }
        return 'U';
    };
    // Resolve the PRIMITIVE WIDTH a version's value really has, by walking its
    // defs (through moves to the ultimate producer) to the first genuine
    // primitive descriptor. Unlike gt(), it does NOT stop at a reference — a
    // reference in the def closure of an INT-USED version is a spurious
    // conflation type (in valid Dalvik an ordered-compare / arithmetic operand
    // cannot be a reference), so it is skipped and the walk continues to the
    // real primitive. Returns "" (UNKNOWN) when no primitive producer is found
    // — e.g. a genuine allocation / reference-returning method — so such a
    // version is left untouched rather than guessed. This is what preserves
    // width: a `long`/`float`/`double`-returning method mistyped a reference is
    // re-typed to 'J'/'F'/'D', never narrowed to int.
    std::function<std::string(IRForm*, std::set<std::string>&)>
        resolve_prim_width =
        [&](IRForm* r, std::set<std::string>& seen) -> std::string {
        if (!r) return {};
        if (r->is_ident()) {
            const std::string sid = r->Vid();
            if (seen.count(sid)) return {};
            seen.insert(sid);
            auto it = defs_of.find(sid);
            if (it == defs_of.end())  // param/no def — declared type
                return is_prim_desc(r->get_type()) ? r->get_type()
                                                   : std::string{};
            // AGGREGATE all sibling defs — do NOT return the first non-empty
            // width (adversarial-review hardening, symmetric to gt()): a
            // conflated move source holding two DIFFERENT primitive widths
            // (a `long` call on one path, a `const int` on another) must
            // report AMBIGUOUS ("") so the widen branch leaves it untouched,
            // not commit whichever def happens to iterate first. Empty
            // (reference / no primitive) siblings are neutral — skipped.
            std::string agreed;
            for (IRForm* d : it->second) {
                auto dr = d->get_rhs();
                if (dr.empty() || !dr[0]) continue;
                std::string w = resolve_prim_width(dr[0].get(), seen);
                if (w.empty()) continue;
                if (agreed.empty()) agreed = w;
                else if (agreed != w) return {};  // width disagreement
            }
            return agreed;
        }
        // A genuine allocation is definitively a reference — no primitive
        // width, so an int-used allocation (impossible in valid Dalvik) is
        // never re-typed.
        if (is_alloc_producer(r)) return {};
        const std::string t = r->get_type();
        return is_prim_desc(t) ? t : std::string{};
    };
    // The single primitive width ALL of a version's defs agree on, or "" — a def
    // that is a genuine reference producer / unresolved (`resolve_prim_width`
    // returns "") or a width disagreement fails the aggregate. Shared by the two
    // branches that re-type only on an unambiguous agreed width: the USE-DRIVEN
    // ref→prim branch (A) and the prim→WIDER branch (D). (Extracted from two
    // byte-identical copies — the sole true duplication in this pass.)
    auto agreed_prim_width = [&](const std::string& vid,
                                 const std::vector<IRForm*>& dvec) -> std::string {
        std::string w;
        for (IRForm* d : dvec) {
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) return {};
            std::set<std::string> seen{vid};
            std::string dw = resolve_prim_width(dr[0].get(), seen);
            if (dw.empty() || (!w.empty() && w != dw)) return {};
            if (w.empty()) w = dw;
        }
        return w;
    };
    // USE-BOUND prim→ref support (design §3). Does an rhs form transitively
    // (through moves) contain a genuine primitive PRODUCER? A move is resolved
    // to its source's defs; a move to a PARAM / input (no def) is NOT a producer
    // — the register's stale primitive type is a conflation artifact, and a
    // ref-arg USE pins the version as a reference in verified Dalvik. A NONZERO
    // constant, an arithmetic / unary / array-length expression, or a
    // PRIMITIVE-returning invoke/field-get IS a producer (that version really
    // holds an int on some path — a genuine conflation needing a split, or
    // lenient-dex garbage — so we must not force it to a reference). Resolving
    // moves is what distinguishes `v4 = p10(Function1 param)` (fixable — the
    // move bottoms out at a param) from `v0 = move vR; vR = x.intValue()`
    // (blocked — the move bottoms out at a genuine int producer, which a
    // form-only check would miss). A move-CYCLE is neutral; an unresolvable def
    // (empty rhs) is treated as a possible producer (block), conservatively.
    //
    // WORK CAP (adversarial-review, mirrors gt_budget): the per-path RAII
    // backtracking below is O(2^N) on a crafted nested move-DIAMOND chain — the
    // same uncatchable CPU-spin family as gt() (which carries gt_budget for
    // exactly this). Today the classification loop always runs gt() on the same
    // (superset) closure FIRST, so gt_budget exhaustion forces `has_unknown →
    // continue` before this ever runs on a pathological closure — but that
    // defense is EMERGENT. Make it EXPLICIT with an independent budget; on
    // exhaustion return `true` (a possible producer → BLOCK the re-type, the
    // conservative/safe bail, matching gt()'s 'U').
    size_t pp_budget = 2'000'000;
    std::function<bool(IRForm*, std::set<std::string>&)> has_prim_producer =
        [&](IRForm* r, std::set<std::string>& seen) -> bool {
            if (pp_budget == 0) return true;          // work cap → conservative
            --pp_budget;
            if (!r) return true;                      // unknown → conservative
            if (r->is_ident()) {                      // move — resolve source
                const std::string sid = r->Vid();
                if (seen.count(sid)) return false;    // cycle → neutral
                seen.insert(sid);
                struct Pop { std::set<std::string>& s; const std::string& k;
                             ~Pop() { s.erase(k); } } pop_{seen, sid};
                auto it = defs_of.find(sid);
                if (it == defs_of.end()) return false;  // param/input — NOT a producer
                for (IRForm* d : it->second) {
                    auto dr = d->get_rhs();
                    if (dr.empty() || !dr[0]) return true;  // unresolvable → block
                    if (has_prim_producer(dr[0].get(), seen)) return true;
                }
                return false;
            }
            if (auto* c = dynamic_cast<Constant*>(r)) {
                if (is_ref(c->get_type())) return false;  // const-string/class
                return c->get_int_value() != 0;           // nonzero int = producer
            }
            if (dynamic_cast<BinaryExpression*>(r) ||
                dynamic_cast<UnaryExpression*>(r) ||
                dynamic_cast<ArrayLengthExpression*>(r))
                return true;                          // arithmetic → real int
            return is_prim_desc(r->get_type());       // prim invoke/field result
        };
    auto no_genuine_prim_producer = [&](const std::string& vid,
                                        const std::vector<IRForm*>& dvec) -> bool {
        for (IRForm* d : dvec) {
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) return false;   // unknown def form → block
            std::set<std::string> seen{vid};
            if (has_prim_producer(dr[0].get(), seen)) return false;
        }
        return true;
    };
    // The narrow-integer family — the widths a `boolean` shares its storage
    // with. J/F/D are excluded so a wide value can never be narrowed to `Z`.
    auto is_narrow_int = [](const std::string& t) {
        return t.size() == 1 &&
               std::string("ZBSCI").find(t[0]) != std::string::npos;
    };
    // dexllm#86 support — is an rhs form provably BOOLEAN-VALUED?
    //
    // The soundness argument INVERTS relative to `has_prim_producer` above, and
    // that inversion is the whole defect. For a REFERENCE re-type a nonzero int
    // constant is proof the value is NOT a reference, so that walk BLOCKS on
    // one. Dalvik has no boolean type — `const/4 v,#1` is exactly how a `true`
    // is written — so the very same constant is proof FOR the boolean. Only 0
    // and 1 qualify: any other integer is a genuine int that a `Z` return
    // cannot be reconciled with, and is left alone (no-worse).
    //
    // Boolean-valued forms: a narrow-int Constant whose value is 0 or 1, and
    // any form whose own type is already `Z` (a Z-returning invoke or
    // field-get). A move is resolved to its source's defs, ALL of which must
    // qualify (aggregating rather than short-circuiting, symmetric to
    // `resolve_prim_width`); a move to a PARAM / input with no def qualifies
    // only if its declared type is `Z`. Everything else — a wider primitive, a
    // reference, an int outside {0,1}, an unresolvable def — BLOCKS.
    //
    // A back edge is NEUTRAL, and a `ground` flag is what makes that safe —
    // the same pair `gt()` arrived at for move CYCLES, for the same reason and
    // with the same two halves. A cycle back edge targets an ancestor frame
    // that already owns that node's defs, so it carries no new ground truth:
    // re-descending would only re-check what the ancestor is checking. Nothing
    // can hide behind it, because this is an ALL-quantifier that short-circuits
    // only on FAILURE — every node reached from the root has its own defs
    // walked on the path that first reaches it, and the root's own defs are
    // walked by `all_defs_boolean_valued` itself.
    //
    // Blocking the back edge instead was the first cut, and it cost the fix on
    // the single most common shape in the corpus: `equals` compiles to a pair of
    // registers that move into EACH OTHER across the branch (`v6 = v5` on one
    // arm, `v5 = v6` on the other), so 749 of the 752 residual sites were this
    // and nothing else.
    //
    // `ground` is the `!sib_any` half: a PURE move cycle with no producer
    // anywhere would otherwise satisfy an all-quantifier vacuously — every step
    // is a move, no step is a counter-example, and the version would be called
    // boolean on no evidence. At least one CONSTANT 0/1 or `Z`-typed producer
    // must be reached. (gt() already reports 'M' → has_unknown → `continue` for
    // that shape, so this is defence in depth, but it makes the resolver answer
    // for itself rather than lean on a caller's guard.)
    //
    // WORK CAP (mirrors pp_budget / gt_budget): the per-path backtracking is
    // O(2^N) on a crafted nested move-diamond chain. On exhaustion return false
    // (BLOCK — the conservative bail, so a crafted input loses a fix rather
    // than gaining a wrong type).
    size_t bv_budget = 2'000'000;
    std::function<bool(IRForm*, std::set<std::string>&, bool&)> is_bool_valued =
        [&](IRForm* r, std::set<std::string>& seen, bool& ground) -> bool {
            if (bv_budget == 0) return false;         // work cap → conservative
            --bv_budget;
            if (!r) return false;                     // unknown → conservative
            if (r->is_ident()) {                      // move — resolve the source
                const std::string sid = r->Vid();
                if (seen.count(sid)) return true;     // back edge → neutral
                seen.insert(sid);
                struct Pop { std::set<std::string>& s; const std::string& k;
                             ~Pop() { s.erase(k); } } pop_{seen, sid};
                auto it = defs_of.find(sid);
                if (it == defs_of.end()) {
                    // A def-less source is a PARAMETER (or an input the graph
                    // does not define).  Consult the DECLARED type where there
                    // is one: a `Param`'s own `get_type()` is mutated by a write
                    // to its register — the same corruption this pass repairs —
                    // so reading it here would contradict the rule the branch
                    // above enforces at the root.  A delta review caught that
                    // this arm said `declared` in its pin and read `get_type()`
                    // in the code; corpus-neutral, and now they agree.
                    auto dp = declared_params.find(sid);
                    const std::string& dt =
                        dp != declared_params.end() ? dp->second : r->get_type();
                    if (dt != "Z") return false;
                    ground = true;
                    return true;
                }
                for (IRForm* d : it->second) {
                    auto dr = d->get_rhs();
                    if (dr.empty() || !dr[0]) return false;  // unresolvable → block
                    if (!is_bool_valued(dr[0].get(), seen, ground)) return false;
                }
                return true;
            }
            if (auto* c = dynamic_cast<Constant*>(r)) {
                if (!is_narrow_int(c->get_type())) return false;  // ref/wide const
                const auto cv = c->get_int_value();
                if (cv != 0 && cv != 1) return false;
                ground = true;
                return true;
            }
            if (r->get_type() != "Z") return false;
            ground = true;
            return true;
        };
    // Is EVERY def of a version provably boolean-valued? The caller skips an
    // empty def set and an unresolvable def blocks, so this is a genuine
    // all-quantifier over ground truth — and `ground` keeps it from being
    // satisfied vacuously by a closure that is nothing but moves.
    // dexllm#86 — a version that IS a PARAMETER carries an implicit incoming
    // definition that `defs_of` does not hold, so `all_defs_boolean_valued` walks
    // only the writes INSIDE the method and cannot see it.  A parameter is
    // re-typable only when its DECLARED type is already `Z`; the `Param`'s own
    // `get_type()` is NOT usable, because writing to a param register mutates it
    // (the same mechanism that corrupts `this`) and that corruption is exactly
    // what this pass repairs.  An unknown vid — no map, i.e. the unit-parity
    // callers — is refused, which is the conservative direction.
    auto declared_param_is_boolean = [&](const std::string& vid,
                                         IRForm* var) -> bool {
        if (!dynamic_cast<Param*>(var)) return true;   // not a parameter at all
        auto it = declared_params.find(vid);
        return it != declared_params.end() && it->second == "Z";
    };
    // MEMOISED per version (dexllm#102 review): the answer is a function of the
    // version alone (`seen` starts at {vid} on every call), and #102 asks it
    // once per seed, once per component member and once per propagation step —
    // so a crafted move chain of N flags re-walked each prefix O(N) times and
    // ran `bv_budget` dry part-way, leaving a component half typed. A verdict
    // reached on an exhausted budget is cached too, so every later reader of
    // the same version gets the SAME (refusing) answer.
    std::unordered_map<std::string, bool> bv_memo;
    auto all_defs_boolean_valued = [&](const std::string& vid,
                                       const std::vector<IRForm*>& dvec) -> bool {
        if (auto m = bv_memo.find(vid); m != bv_memo.end()) return m->second;
        bool ground = false, ok = true;
        for (IRForm* d : dvec) {
            auto dr = d->get_rhs();
            std::set<std::string> seen{vid};
            if (dr.empty() || !dr[0] ||
                !is_bool_valued(dr[0].get(), seen, ground)) { ok = false; break; }
        }
        return bv_memo[vid] = ok && ground;
    };

    // dexllm#102 — the MOVE COMPONENT of a `Z` seed. `boolean v0 … int v2;
    // v2 = v0;` does not compile, and neither does `boolean v1 = v2` with an int
    // `v2`, so both ends of every move must end the same type: a seed is
    // re-typed only when its whole move-connected component can be boolean, and
    // then the whole component is. Found when #102 widened the `Z` sources:
    // `Boolean.valueOf(v1)` made the flag `v1` a seed, the propagation reached
    // its source `v0`, and `v0` was also moved into the int index `v2`
    // (int-reuse.dex `sharedConst`, the `SwitchCompat.stopDrag` shape); the
    // other direction was `CoordinatorLayout.offsetChildToAnchor`'s
    // `int v0_5 = v14`. #86's propagation went backwards only and LEFT a source
    // that failed a guard, accepting `boolean seed = intSource`; the component
    // rule refuses that seed instead.
    //
    // A move that only one CONSTANT reaches is not such a flow: RegisterPropa-
    // gation renders the literal there (`v0_1 = 1`), not the source version —
    // bool-return.dex `viaLocalConflated`, the #94 `OnlyAConstantReaches` rule.
    std::unordered_map<IRForm*, int> mloc;
    for (NodeBase* n : graph.nodes)
        for (auto& [loc, ins] : LocWithIns(n))
            if (ins) mloc[ins.get()] = loc;
    std::unordered_map<std::string, std::vector<std::string>> move_dests;
    {
        for (auto& [dvid, dv] : defs_of)
            for (IRForm* d : dv) {
                if (!dynamic_cast<MoveExpression*>(d)) continue;
                auto dr = d->get_rhs();
                if (dr.empty() || !dr[0] || !dr[0]->is_ident()) continue;
                const std::string sid = dr[0]->Vid();
                auto ml = mloc.find(d);
                if (ml != mloc.end() &&
                    OnlyAConstantReaches(graph, ud, sid, ml->second))
                    continue;
                move_dests[sid].push_back(dvid);
            }
    }
    // Is `v` used where Java needs a NUMBER, at a position anything but one
    // constant reaches? A use only a lone constant reaches renders that
    // constant (RegisterPropagation), so it says nothing about the version's
    // type — #94's `z_pos` rule, read here through the same
    // `OnlyAConstantReaches`. `const/4 v0, #1` compared `p6 >= v0`, passed at
    // `obtainUpdateOp(I…)` and later moved into the returned flag
    // (AdapterHelper.onItemRangeInserted) is a boolean whose int uses are all
    // the literal `1`. A use recorded without a position refuses.
    auto numeric_use = [&](const std::string& v) -> bool {
        if (!int_use_vids.count(v) && !int_required_vids.count(v) &&
            !prim_use_vids.count(v))
            return false;
        bool any = false;
        for (auto* pm : {&int_pos, &num_pos})
            if (auto it = pm->find(v); it != pm->end())
                for (IRForm* at : it->second) {
                    any = true;
                    auto l = mloc.find(at);
                    if (l == mloc.end() ||
                        !OnlyAConstantReaches(graph, ud, v, l->second))
                        return true;
                }
        return !any;
    };
    std::unordered_map<std::string, std::vector<std::string>> move_srcs;
    for (auto& [src, dvs] : move_dests)
        for (const std::string& d : dvs) move_srcs[d].push_back(src);
    // Can the WHOLE move-connected component of `vid` be boolean? Every member
    // must pass the guards the `Z` branch applies to its seed; a member that
    // cannot (a non-boolean def, a numeric or object use, a reference or wide
    // type) refuses the whole component, because typing any part of it `Z`
    // leaves a move between a boolean and a number.
    //
    // The verdict is decided ONCE per component and recorded for EVERY member
    // (dexllm#102 review): asking it per seed re-walked the same component for
    // each of its members, and a verdict that depends on how much budget was
    // left could then differ between two members of one component.
    std::unordered_map<std::string, bool> comp_memo;
    auto component_ok = [&](const std::string& vid) -> bool {
        if (auto m = comp_memo.find(vid); m != comp_memo.end()) return m->second;
        // membership first (cheap), then the guards over all of it
        std::vector<std::string> members{vid};
        std::unordered_set<std::string> seen{vid};
        for (size_t i = 0; i < members.size(); ++i)
            for (auto* adj : {&move_dests, &move_srcs})
                if (auto it = adj->find(members[i]); it != adj->end())
                    for (const std::string& n : it->second)
                        if (seen.insert(n).second) members.push_back(n);
        auto member_ok = [&](const std::string& v) -> bool {
            if (numeric_use(v) || object_vids.count(v)) return false;
            auto dv = defs_of.find(v);
            if (dv == defs_of.end() || dv->second.empty()) return false;
            auto vv = dv->second[0]->var_map.find(v);
            if (vv == dv->second[0]->var_map.end() || !vv->second) return false;
            const std::string t = vv->second->get_type();
            if (t == "Z") return true;
            if (!is_narrow_int(t)) return false;
            if (dynamic_cast<ThisParam*>(vv->second.get())) return false;
            if (!declared_param_is_boolean(v, vv->second.get())) return false;
            return all_defs_boolean_valued(v, dv->second);
        };
        bool ok = members.size() <= 100000;           // work cap → refuse
        for (size_t i = 0; ok && i < members.size(); ++i) ok = member_ok(members[i]);
        for (const std::string& m : members) comp_memo[m] = ok;
        return ok;
    };

    // dexllm#88 — is an rhs form a provably W-valued ("F"/"D") producer? The
    // soundness argument is the dexllm#86 one with the width changed: a Dalvik
    // constant is UNTYPED, so an int-typed narrow `Constant` IS a float when it
    // reaches a float use (any value — the bits ARE the float), and a
    // `const-wide` ("J") likewise for a double. A producer whose OWN type is W
    // (a float op, an `F`-returning invoke, an `F` field, an `aget` off a
    // `float[]`, a cast TO float) qualifies. Anything else — an int op (`cmp-float` included: it carries the OPERAND width but produces an int), an
    // int-returning call, a reference, an unresolvable def — BLOCKS: that
    // version holds a genuine int on some path and no single Java type fits.
    // Moves resolve to their source's defs with a NEUTRAL back edge and a
    // `ground` requirement, the pair `is_bool_valued` uses for the same reason.
    // A def-less source is a parameter; only its DECLARED type is trusted (a
    // write to a param register corrupts the `Param`'s own type).
    size_t fv_budget = 2'000'000;
    std::function<bool(IRForm*, const std::string&, std::set<std::string>&,
                       bool&)> is_fp_valued =
        [&](IRForm* r, const std::string& w, std::set<std::string>& seen,
            bool& ground) -> bool {
            if (fv_budget == 0) return false;         // work cap → conservative
            --fv_budget;
            if (!r) return false;
            if (r->is_ident()) {
                const std::string sid = r->Vid();
                if (seen.count(sid)) return true;     // back edge → neutral
                seen.insert(sid);
                struct Pop { std::set<std::string>& s; const std::string& k;
                             ~Pop() { s.erase(k); } } pop_{seen, sid};
                auto it = defs_of.find(sid);
                if (it == defs_of.end()) {
                    auto dp = declared_params.find(sid);
                    const std::string& dt =
                        dp != declared_params.end() ? dp->second : r->get_type();
                    if (dt != w) return false;
                    ground = true;
                    return true;
                }
                for (IRForm* d : it->second) {
                    auto dr = d->get_rhs();
                    if (dr.empty() || !dr[0]) return false;
                    if (!is_fp_valued(dr[0].get(), w, seen, ground)) return false;
                }
                return true;
            }
            if (auto* c = dynamic_cast<Constant*>(r)) {
                const std::string ct = c->get_type();
                const bool ok = (w == "F") ? is_narrow_int(ct) && ct != "Z"
                                           : ct == "J";
                if (!ok) return false;
                ground = true;
                return true;
            }
            // `cmp-float` / `cmp-double` / `cmp-long` carry the OPERAND width
            // as their type but PRODUCE an int (-1/0/1)
            if (dynamic_cast<BinaryCompExpression*>(r)) return false;
            if (dynamic_cast<CastExpression*>(r)) {
                if (r->get_type() != w) return false;   // the RESULT width
            } else if (auto* ue = dynamic_cast<UnaryExpression*>(r)) {
                if (ue->type != w) return false;        // neg-float, not arg type
            } else if (r->get_type() != w) {
                return false;
            }
            ground = true;
            return true;
        };
    auto all_defs_fp_valued = [&](const std::string& vid,
                                  const std::vector<IRForm*>& dvec,
                                  const std::string& w) -> bool {
        bool ground = false;
        for (IRForm* d : dvec) {
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) return false;
            std::set<std::string> seen{vid};
            if (!is_fp_valued(dr[0].get(), w, seen, ground)) return false;
        }
        return ground;
    };
    // The guards a version must pass to be re-typed to W, shared by the seed
    // branch and the backwards propagation so the two cannot drift.
    auto fp_retypable = [&](const std::string& vid, IRForm* var,
                            const std::vector<IRForm*>& dvec,
                            const std::string& w) -> bool {
        const std::string cur = var->get_type();
        // A REFERENCE `cur` is admitted too: a float can be typed `Object` by
        // SplitConflatedVersion (a constant sharing a register with a `Paint`)
        // and then narrowed to the CONSTANT's `I` by the use-driven ref→prim
        // branch, which cannot know an untyped constant is a float. The def
        // proof below still refuses any genuine reference producer.
        if (cur == w || (!is_prim_desc(cur) && !is_ref(cur))) return false;
        if (nonfp_use.count(vid) || fp_conflict.count(vid) ||
            object_vids.count(vid)) return false;
        auto fu = fp_use.find(vid);
        if (fu != fp_use.end() && fu->second != w) return false;
        if (dynamic_cast<ThisParam*>(var)) return false;
        if (dynamic_cast<Param*>(var)) {
            auto dp = declared_params.find(vid);
            if (dp == declared_params.end() || dp->second != w) return false;
        }
        return all_defs_fp_valued(vid, dvec, w);
    };
    // Recover the ARRAY type of an array-used version from its def(s): every def
    // must produce an ARRAY (a def rhs whose type starts with '[', incl. a
    // check-cast to an array, a move off an array var, an array-returning
    // method) or be the null constant (array-compatible). A non-array,
    // non-null def, an unresolved def, or two disagreeing array types → bail
    // (a genuine conflation, not a lost array type). Returns the agreed array
    // descriptor, else "".
    auto resolve_array_type = [&](const std::vector<IRForm*>& dvec)
            -> std::string {
        std::string at;
        for (IRForm* d : dvec) {
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) return {};       // unknown → bail
            if (auto* c = dynamic_cast<Constant*>(dr[0].get()))
                if (!is_ref(c->get_type()) && c->get_int_value() == 0)
                    continue;                          // null → array-compatible
            std::string t = dr[0]->get_type();
            if (t.size() >= 2 && t[0] == '[') {        // an array producer
                if (at.empty()) at = std::move(t);
                else if (at != t) return {};           // conflicting arrays
            } else {
                return {};                             // non-array, non-null
            }
        }
        return at;
    };
    // Two-phase: classify every version reading ONLY pre-mutation types
    // (so the two directions can't interfere), then apply. Direction is
    // symmetric: a version whose current type disagrees with its provable
    // ground truth (ALL defs primitive/null → primitive; ALL defs
    // reference/null with agreeing class → that class) is re-typed. A
    // version with BOTH a real primitive forcer and a real reference is a
    // GENUINE conflation (needs a version split) and is left untouched, as
    // is any version with an unresolved ('U'/'M') def.
    std::vector<std::pair<IRForm*, std::string>> retypes;
    std::vector<std::string> z_seeds;   // dexllm#86 — vids the Z branch re-typed
    std::vector<std::pair<std::string, std::string>> fp_seeds;  // dexllm#88
    // dexllm#88 — the float re-types, held apart until the FORWARD check below
    // has had its say (vid -> the Variable and its width)
    std::unordered_map<std::string, std::pair<IRForm*, std::string>> fp_retypes;
    for (auto& [vid, dvec] : defs_of) {
        if (dvec.empty()) continue;
        auto vit = dvec[0]->var_map.find(vid);
        if (vit == dvec[0]->var_map.end() || !vit->second) continue;
        const std::string cur = vit->second->get_type();
        // B (array-use-driven typing): a version used as an array base but typed
        // a NON-array (`Object` from a conflation, or a lost move-source array
        // type) is re-typed to the array type recovered from its def(s), so
        // every array use (`v[i]`, `v.length`, `arr = v`) becomes valid at once
        // — the root-cause fix vs a per-use `((T[]) v)` cast.
        if (array_use_vids.count(vid) && !(cur.size() >= 2 && cur[0] == '[')) {
            std::string at = resolve_array_type(dvec);
            if (!at.empty()) {
                retypes.emplace_back(vit->second.get(), at);
                continue;
            }
        }
        const bool cur_ref = is_ref(cur), cur_prim = is_prim_desc(cur);
        if (!cur_ref && !cur_prim) continue;
        // dexllm#88 — USE-BOUND int→float/double (see `fp_use`). Runs before
        // the gt() classification because that one reports an `aget` / a
        // conflated register as 'U' and would `continue` past a version this
        // branch proves from its own defs. It only records a CANDIDATE and
        // falls through: the forward move check below can still drop it, and a
        // dropped candidate must leave the version to the branches that follow
        // exactly as before this pass existed (a first cut `continue`d here, and
        // three versions the prim→WIDER branch types `float` came out `int`).
        // A candidate that survives overrides whatever those branches decided
        // for the same Variable — the use-driven ref→prim branch would narrow a
        // float constant to `I` (`drawShadow`).
        {
            auto fu = fp_use.find(vid);
            if (fu != fp_use.end() &&
                fp_retypable(vid, vit->second.get(), dvec, fu->second)) {
                fp_retypes[vid] = {vit->second.get(), fu->second};
                fp_seeds.emplace_back(vid, fu->second);
            }
            // A version ALREADY typed W and used only as W is a proof too: it
            // seeds the backwards propagation (its move SOURCE held a W at the
            // move) without needing a re-type of its own. Without it a float
            // that reaches its float use only through a move into an already
            // `float` register kept `int` (`drawShadow`'s `v15_0`).
            if (fu != fp_use.end() && cur == fu->second &&
                !nonfp_use.count(vid) && !fp_conflict.count(vid))
                fp_seeds.emplace_back(vid, fu->second);
        }
        bool has_ref = false, has_prim = false, has_unknown = false;
        bool ref_conflict = false;
        std::string prim_type, ref_type;
        for (IRForm* d : dvec) {
            std::set<std::string> seen{vid};
            auto dr = d->get_rhs();
            if (dr.empty() || !dr[0]) { has_unknown = true; continue; }
            std::string ct;
            char c = gt(dr[0].get(), seen, ct);
            if (c == 'R') { has_ref = true;
                if (ref_type.empty()) ref_type = ct;
                else if (is_ref(ct) && ct != ref_type) ref_conflict = true; }
            else if (c == 'U' || c == 'M') has_unknown = true;
            else if (c == 'P') { has_prim = true;
                if (prim_type.empty()) prim_type = ct; }
            // 'N' (null/zero) is neutral — compatible with either type.
        }
        // USE-DRIVEN ref→prim (width-resolved) — runs BEFORE the def-only
        // guards below. A reference-typed version USED AS AN INTEGER (an
        // ordered comparison / arithmetic operand / array index) is, in valid
        // Dalvik, provably a primitive on that path: the verifier rejects
        // those operations on a reference, so a 'R' reached only through moves
        // is a SPURIOUS conflation type (a stale reference copied off a
        // mistyped sibling register). This is the residual that looked like it
        // needed a "version split" but has NO real reference use.
        //
        // ADVERSARIAL-REVIEW HARDENING: re-type ONLY when EVERY def resolves
        // to a primitive width AND they all AGREE. If ANY def is a GENUINE
        // reference producer (an allocation / reference-returning method /
        // reference field — `resolve_prim_width` returns ""), the register is
        // a GENUINE object+int conflation (a real object on one path, an int
        // on another) that needs a version split — left untouched, so it is
        // never re-typed to `int` while `return v` / `throw v` / a reference
        // argument uses the object arm (the `object_vids` receiver/field guard
        // does not cover those positions). If the widths DISAGREE (I vs J) the
        // register is a genuine mixed-width conflation — left untouched to
        // avoid truncating a long/float/double to int. A boolean (Z) width is
        // left too (a boolean used as an int is a genuine boolean/int
        // conflation). The `object_vids` check is kept as belt-and-suspenders.
        if (cur_ref && int_use_vids.count(vid) &&
            !object_vids.count(vid)) {
            std::string w = agreed_prim_width(vid, dvec);
            if (!w.empty() && w != "Z") {
                retypes.emplace_back(vit->second.get(), w);
                continue;
            }
        }
        // Any unresolved def, a genuine ref+prim merge, or disagreeing
        // reference producers → refuse (the genuine ref+prim conflation is typed
        // Object by SplitVariables, which has the reaching-def info to identify
        // it PRECISELY — the gt-based has_ref/has_prim here over-includes
        // arithmetic/false-'R' cases that render fine, so it must NOT act).
        if (has_unknown || (has_ref && has_prim)) continue;
        if (cur_ref && has_prim) {
            // CASCADE (ref→prim): ref-typed but provably primitive. Skip if
            // used AS AN OBJECT (a reference producer we failed to detect).
            if (object_vids.count(vid)) continue;
            // A MULTI-def all-primitive version is def-confirmed. A SINGLE-def
            // version (a lone primitive-returning method typed reference by
            // register conflation — `String v = p.indexOf(',')` then `v >= 0`
            // / `v + 1`) additionally requires USE-corroboration: a clear
            // integer use proves the primitive, and an ambiguous single-def
            // version (never used as an int — e.g. `String v = indexOf();
            // return v` where the method returns String) is a genuine
            // conflation no single type satisfies, so it is left untouched
            // rather than guessed. (Multi-def prim merges keep the original,
            // def-driven behaviour — no use requirement.)
            if (dvec.size() < 2 && !int_use_vids.count(vid)) continue;
            // A `boolean` (Z) value cannot be an arithmetic / ordered-compare
            // operand in Java, and `int v = booleanMethod()` is equally
            // invalid — a Z-returning def that reaches an integer use is a
            // genuine boolean/int register conflation no single type
            // satisfies. Leave it (DAD's reference type) rather than emit a
            // new `boolean v; v + 1` flavour of invalid Java (adversarial-
            // review nit; needs a version split to resolve). B/S/C stay
            // re-typed — `byte v; v + 1` is valid (numeric promotion).
            if (prim_type == "Z" && int_use_vids.count(vid)) continue;
            retypes.emplace_back(vit->second.get(),
                                 prim_type.empty() ? "I" : prim_type);
        } else if (cur_prim && has_ref && is_ref(ref_type) && !ref_conflict &&
                   (dvec.size() >= 2 || object_vids.count(vid)) &&
                   !dynamic_cast<ThisParam*>(vit->second.get())) {
            // Belt-and-suspenders (adversarial-review): a `this` / super
            // <init>-base register is always reference-typed, so the cur_prim
            // gate already excludes it; the explicit ThisParam check makes the
            // exclusion STRUCTURAL (matching the first FixInitResultTypes
            // pass) rather than incidental — re-typing `this` would corrupt
            // the writer's super-vs-this detection.
            // MIRROR (prim→ref): primitive-typed but really a reference. Two
            // shapes: a MULTI-def version whose defs are a reference + null
            // (`int v = ObjectAnimator.ofFloat(...)` + `v = 0`, then
            // `v.addListener()` / `return v`); or a SINGLE-def version that is
            // USE-corroborated as an OBJECT — a lone reference-returning method
            // typed `int` by register conflation (`int v2 =
            // getChildViewHolderInt(...); v2.isRemoved(); v2.itemView`), where
            // the receiver / field-owner use proves the reference (symmetric
            // to the single-def cascade's int-use proof).
            // USE-CORROBORATION (symmetric to object_vids, adversarial-review
            // hardening): skip if the version is ever used in an INTEGER
            // context (arithmetic operand, array index, unary operand). The
            // DEF side can look all-reference for a genuinely-conflated
            // register whose reference arm is a String param moved in while
            // the same register is reused as an int — split_variables did not
            // separate them, so `v = strParam` (an 'R' def) and `v = 0` (an
            // 'N' def) hide the int nature that only the USES expose. Without
            // this guard the mirror mis-typed `int v6` → `String v6` with
            // `v6 - 1` / `v6 <= 10` (uncompilable). An int-used version is a
            // genuine conflation (needs a version split) → leave DAD's type.
            if (int_use_vids.count(vid)) continue;
            retypes.emplace_back(vit->second.get(), ref_type);
        } else if (cur_prim && !has_ref && !int_use_vids.count(vid) &&
                   !ref_use_type(vid).empty() &&
                   no_genuine_prim_producer(vid, dvec) &&
                   !dynamic_cast<ThisParam*>(vit->second.get())) {
            // USE-BOUND prim→ref (design §3, Phase 2 — jadx "type bound from
            // use"): a primitive-typed version with NO reference DEF (the
            // existing mirror needs one — `has_ref`) but whose reference nature
            // is pinned only by a USE (a reference argument, a field store, or a
            // throw — see `ref_use_type`). The `v4 = p10(Function1)` shape: a
            // Dalvik register shared between a Function1 param and a scratch
            // local, so split_variables typed the version `int` (last write),
            // the reference is lost from every def (a move off the conflated
            // register reports type I), and it survives ONLY at the ref use
            // `actor(…, v4, …)`. In VERIFIED Dalvik a value at a reference USE
            // position IS a reference (the verifier rejects an int there), and
            // this version is NEVER used as an int (`!int_use_vids`) and has NO
            // genuine primitive producer (`no_genuine_prim_producer` — only
            // moves / null / non-prim results), so it cannot really be an int:
            // the primitive type is a register-conflation artifact. Re-type to
            // the use-bound reference type (exact-match: `ref_use_conflict` skips
            // a version pinned at two different types rather than computing an
            // LUB). The `= 0` def then renders `= null` via the existing
            // reference-lhs null render. Lenient-dex caveat: an unverified
            // `refCall(intVar)` could over-fire, but that is garbage-in/garbage-
            // out (same documented precedent as the other use-corroborated
            // re-types).
            retypes.emplace_back(vit->second.get(), ref_use_type(vid));
        } else if (cur == "Z" && dynamic_cast<Param*>(vit->second.get()) &&
                   component_ok(vid)) {
            // A boolean parameter the method writes is boolean already; what is
            // moved into it is not yet.
            z_seeds.push_back(vid);
        } else if (cur_prim && cur != "Z" && is_narrow_int(cur) &&
                   bool_use_vids.count(vid) &&
                   !numeric_use(vid) &&
                   !object_vids.count(vid) &&
                   !dynamic_cast<ThisParam*>(vit->second.get()) &&
                   declared_param_is_boolean(vid, vit->second.get()) &&
                   all_defs_boolean_valued(vid, dvec) &&
                   component_ok(vid)) {
            // USE-BOUND int→Z (dexllm#86, sources widened by #102) — a
            // DECLARED `Z` position as a constraint: a `Z` return (#86), a `Z`
            // parameter, a `Z` field store, an `aput-boolean` value (#102).
            // Dalvik has no boolean, so every `const*` builds an int-typed
            // value and DAD's last-write typing leaves a boolean flag declared
            // `int`; returning it from a `Z` method, or passing it at a `Z`
            // parameter, is uncompilable Java (`int` → `boolean` has no
            // widening). Measured on the bundled corpus this is not an
            // occasional slip: 57 of the 60 sites where a `boolean` method
            // returns a VARIABLE declared it `int` (#86), and 1,878 `int`
            // locals passed at a `Z` parameter (#102).
            //
            // The PROOF is the def-anchor below, not the position. #86 first
            // said "in verified Dalvik `return v` in a `Z` method requires v to
            // hold a boolean", and that is FALSE: ART checks only the CATEGORY
            // at a narrow-integral parameter, field store or array store
            // (method_verifier.cc VerifyInvocationArgsFromIterator `IsIntegral
            // Types`, VerifyPrimitivePut), and its `return` explicitly takes an
            // Integer for a boolean ("Compilers may ... use integer values for
            // boolean ... return types"). What the position says is that JAVA
            // needs a boolean there; that a boolean is what the register HOLDS
            // is proven by `all_defs_boolean_valued` — every def a 0/1 constant
            // or a `Z` producer — so the re-type is sound whatever the verifier
            // allows. The `record`/`ref_use_type` channel cannot carry this — it
            // is gated on `is_ref`, by design, because every OTHER use-bound
            // source pins a reference.
            //
            // The anti-conflation guards are needed because a register genuinely
            // shared between a flag and an int satisfies neither type. THREE
            // sets, and it takes all three — the first cut had two and an
            // adversarial review turned valid corpus Java into invalid with the
            // third missing:
            //   `int_use_vids`      arithmetic, ordered comparison, array INDEX.
            //                       `==`/`!=` are correctly excluded, so a plain
            //                       `if (v != 0)` flag test does NOT block.
            //   `int_required_vids` array-creation size and `switch` selector —
            //                       NOT a subset of the above, which is why it
            //                       is consulted separately.
            //   `prim_use_vids`     a non-boolean primitive ARGUMENT, field
            //                       store or array-store VALUE (dexllm#86) —
            //                       positions neither of the others records.
            // `object_vids` blocks a version also used as an object, and the
            // ThisParam exclusion is the same structural belt-and-suspenders the
            // mirror branch carries (a `this = X` reuse can leave the receiver
            // primitive-typed, and re-typing it would corrupt the writer's
            // super-vs-this detection).
            //
            // DEF-anchored as well as use-corroborated: EVERY def must be
            // provably boolean-valued (`all_defs_boolean_valued`), so a version
            // holding a real int on any path is left. `is_narrow_int(cur)` keeps
            // a J/F/D version out, so nothing can be narrowed.
            //
            // No emitter change is needed and that is the point of fixing it
            // HERE: with the version typed `Z`, `write_inplace_if_possible`
            // already renders `= true` / `= false` and the declaration already
            // renders `boolean v`, in the text AND the AST. Doing it in the
            // Writer would have been the masking variant.
            retypes.emplace_back(vit->second.get(), "Z");
            z_seeds.push_back(vid);
        } else if (cur_prim && int_required_vids.count(vid) &&
                   (cur == "J" || cur == "F" || cur == "D")) {
            // dexllm#94 — prim→NARROWER, the mirror of the branch below. A
            // version typed `long` / `float` / `double` but used where only an
            // INT is legal (an array index, a `switch` selector, an array-
            // creation size — `int_required_vids`) is, in verified Dalvik, an
            // int on that path: the verifier rejects a wide or float register
            // there. Its J/F/D type is a register-conflation artifact — an
            // UNSPLIT register keeps its last write, and a `move` from a
            // sibling copies that sibling's stale type (`double v4 = 0; …
            // v0_2[v4]` in `QuantizerWu.createBoxes`, where `move v4, v6`
            // copied the D of an earlier `cmpg-double v6`).
            //
            // USE-corroborated AND DEF-anchored, the same pair the widening
            // branch uses: EVERY def must resolve (through moves) to the SAME
            // narrow integer width, so a genuine wide/float producer on any
            // path (`agreed_prim_width` → "J"/"F"/"D", or a disagreement → "")
            // leaves the version alone. `Z` is not accepted — a boolean index
            // is not what any compiler emits and a boolean/int conflation has
            // no single right answer. Disjoint from the branch below by the
            // `int_required_vids` gate.
            const std::string w = agreed_prim_width(vid, dvec);
            if (w == "I" || w == "S" || w == "B" || w == "C")
                retypes.emplace_back(vit->second.get(), w);
        } else if (cur_prim && !int_required_vids.count(vid)) {
            // prim→WIDER-prim: an `int`-typed version whose value is really a
            // WIDER primitive — `int v = System.currentTimeMillis()` /
            // `int v = Long.parseLong(s)` (long returned into a wide register
            // whose split version DAD mistyped `int`). `int v = <long>` is an
            // uncompilable narrowing. Re-type to the def width when EVERY def
            // resolves to the SAME primitive and it is WIDER than the current
            // type (an assignment `cur v = w` that would be an invalid
            // narrowing). Disjoint from the ref→prim / mirror branches
            // (cur_prim, not cur_ref). Guarded by INT-REQUIRED use — an array
            // index (`arr[longV]`), a `switch` selector (`switch(longV)`), or
            // an array-creation size (`new int[longV]`) are all invalid for a
            // wide type — but NOT by ordinary arithmetic / comparison, which
            // is valid on a wide value, so unlike the mirror this does not
            // skip all int uses.
            std::string w = agreed_prim_width(vid, dvec);
            // Java widening order for assignment: {Z,B,C,S,I}=1 < J=2 < F=3 <
            // D=4. `cur v = w` is an invalid narrowing iff rank(w) > rank(cur).
            auto rank = [](const std::string& t) {
                if (t == "D") return 4; if (t == "F") return 3;
                if (t == "J") return 2; return 1;
            };
            if (!w.empty() && rank(w) > rank(cur))
                retypes.emplace_back(vit->second.get(), w);
        }
    }
    // dexllm#86 — PROPAGATE `Z` BACKWARDS along move edges, so a move-connected
    // group is re-typed TOGETHER.  Typing only the RETURNED member is a partial
    // answer that trades one invalid line for another: `equals` compiles to two
    // registers that move into each other, so re-typing just the returned one
    // gives `boolean v6 = false; … v6 = v5;` with `v5` still `int` — the
    // `T v = varOfOtherKind` bucket, measured at +16 lines for the def-blocking
    // variant of the resolver and +147 for the cycle-neutral one.  Both are the
    // SAME structural flaw, so it is fixed here rather than avoided by keeping
    // the resolver weak.
    //
    // SOUND for the same reason the seed is: if `v6` provably holds a boolean
    // and its value came from `move v6, v5`, then `v5` held that boolean at the
    // move.  So a source is re-typed only when it independently satisfies EVERY
    // guard the seed did — never int-used, never object-used, not `this`, a
    // narrow non-Z primitive today, and all of its OWN defs boolean-valued.  A
    // source failing any of them is a genuine conflation and is left, which is
    // exactly the case the `v = v` line will still show.
    //
    // TERMINATES: a version enters `zed` once and is never revisited, so the
    // worklist is bounded by the number of versions and each is expanded once.
    // DETERMINISM: `z_seeds` follows `defs_of`, an unordered_map, so the
    // worklist ORDER varies per process. The resulting SET does not — a source
    // is re-typed iff it is move-reachable from a seed and passes guards that
    // read only PRE-mutation state. That holds WHILE `bv_budget` is unexhausted:
    // the budget is one per-pass counter spent in `defs_of` order, so on
    // exhaustion WHICH versions were resolved before it ran out is
    // order-dependent — the same posture as the pre-existing `gt_budget`, and
    // unreached on every measured input (9 runs x 3 `PYTHONHASHSEED`s give one
    // digest). A version another branch already
    // re-typed would be a genuine hazard: two entries for one Variable with
    // DIFFERENT types, resolved by whichever `retypes` order the run produced.
    // No branch can currently collide (each requires def shapes this one
    // excludes), so `already` is defence in depth by POINTER identity, which is
    // the identity that decides the outcome.
    {
        std::unordered_set<const IRForm*> already;
        for (auto& [var, t] : retypes) already.insert(var);
        std::unordered_set<std::string> zed(z_seeds.begin(), z_seeds.end());
        std::vector<std::string> work = z_seeds;
        while (!work.empty()) {
            const std::string cur_vid = work.back();
            work.pop_back();
            // the versions this one is moved FROM (backwards, #86) and, since
            // dexllm#102, the versions it is moved INTO (forwards): both ends of
            // a move must end the same type, or the move is `int v0 = v14` with
            // a boolean `v14` (CoordinatorLayout.offsetChildToAnchor). A
            // destination passes the same guards a source does; `component_ok`
            // already refused a seed whose component holds any that cannot.
            std::vector<std::string> nbrs;
            if (auto dit = defs_of.find(cur_vid); dit != defs_of.end())
                for (IRForm* d : dit->second) {
                    auto dr = d->get_rhs();
                    if (!dr.empty() && dr[0] && dr[0]->is_ident())
                        nbrs.push_back(dr[0]->Vid());
                }
            if (auto mit = move_dests.find(cur_vid); mit != move_dests.end())
                nbrs.insert(nbrs.end(), mit->second.begin(), mit->second.end());
            for (const std::string& sid : nbrs) {
                if (sid.empty() || zed.count(sid)) continue;
                auto sdefs = defs_of.find(sid);
                if (sdefs == defs_of.end() || sdefs->second.empty()) continue;
                auto svit = sdefs->second[0]->var_map.find(sid);
                if (svit == sdefs->second[0]->var_map.end() || !svit->second) continue;
                const std::string st = svit->second->get_type();
                if (st == "Z" || !is_narrow_int(st)) continue;
                if (numeric_use(sid) || object_vids.count(sid)) continue;
                if (dynamic_cast<ThisParam*>(svit->second.get())) continue;
                if (!declared_param_is_boolean(sid, svit->second.get())) continue;
                if (already.count(svit->second.get())) continue;
                if (!all_defs_boolean_valued(sid, sdefs->second)) continue;
                retypes.emplace_back(svit->second.get(), "Z");
                already.insert(svit->second.get());
                zed.insert(sid);
                work.push_back(sid);
            }
        }
    }
    // dexllm#88 — PROPAGATE the float/double width BACKWARDS along move edges,
    // for the reason the `Z` propagation above gives: `v4 = v5` where only v4
    // is float-used would otherwise leave `int v5` beside `float v4 = v5`. A
    // source is re-typed only when it passes every guard the seed did
    // (`fp_retypable`); one that fails is a genuine conflation and is left.
    // Terminates for the same reason: a version enters `fed` once.
    {
        std::unordered_set<std::string> fed;
        for (auto& [v, w] : fp_seeds) fed.insert(v);
        std::vector<std::pair<std::string, std::string>> work = fp_seeds;
        while (!work.empty()) {
            auto [cur_vid, w] = work.back();
            work.pop_back();
            auto dit = defs_of.find(cur_vid);
            if (dit == defs_of.end()) continue;
            for (IRForm* d : dit->second) {
                auto dr = d->get_rhs();
                if (dr.empty() || !dr[0] || !dr[0]->is_ident()) continue;
                const std::string sid = dr[0]->Vid();
                if (sid.empty() || fed.count(sid)) continue;
                auto sdefs = defs_of.find(sid);
                if (sdefs == defs_of.end() || sdefs->second.empty()) continue;
                auto svit = sdefs->second[0]->var_map.find(sid);
                if (svit == sdefs->second[0]->var_map.end() || !svit->second)
                    continue;
                if (!fp_retypable(sid, svit->second.get(), sdefs->second, w))
                    continue;
                fp_retypes[sid] = {svit->second.get(), w};
                fed.insert(sid);
                work.emplace_back(sid, w);
            }
        }
    }
    // dexllm#88 — the MOVE RULE: both sides of a move must end the same width.
    // A source re-typed W moving into a destination that stays non-W prints
    // `int v1; … v1 = v0;` with `v0` a float — the partial re-type dexllm#86
    // recorded, one direction over (a delta review constructed it: the
    // destination refused for an int-used OTHER arm). A destination re-typed W
    // fed by a source that stays non-W prints `float v0 = v1`, which compiles
    // and WIDENS the int's bits — a wrong value. So the losing side is dropped,
    // to a fixpoint over both adjacency directions (a drop can orphan either
    // neighbour). This one rule replaces a backwards closure of int uses over
    // moves and a def-walk check of the move source: both are the int-use case
    // of it.
    //
    // One exception, bounded three ways: a destination that is non-W only
    // because of a REFERENCE use (no primitive one), that has a reference arm
    // (a `move-object` or non-move def), while the source can never be 0 — a nonzero float cannot
    // reach a reference slot in verified Dalvik, so that destination is a
    // register DAD left unsplit (`GradientColorInflaterCompat`: a `float[]` on
    // the other path) and the source keeps its type.
    // A 0, however, is also `null` (ART's Zero type), so a source that can be 0
    // and reaches a reference slot is dropped (`Integer v1 = v0` with `v0` a
    // float does not compile — the same review).
    {
        std::unordered_map<std::string, std::vector<std::string>> dsts_of,
            srcs_into;
        for (auto& [dst, src] : fp_moves) {
            dsts_of[src].push_back(dst);
            srcs_into[dst].push_back(src);
        }
        // vids whose def closure can hold a 0 constant (forward over moves)
        std::unordered_set<std::string> can_be_zero;
        std::vector<std::string> zq;
        for (auto& [v, dvec] : defs_of)
            for (IRForm* d : dvec) {
                auto dr = d->get_rhs();
                auto* c = (!dr.empty() && dr[0])
                              ? dynamic_cast<Constant*>(dr[0].get()) : nullptr;
                if (c && !is_ref(c->get_type()) && c->get_int_value() == 0 &&
                    can_be_zero.insert(v).second)
                    zq.push_back(v);
            }
        while (!zq.empty()) {
            const std::string v = std::move(zq.back());
            zq.pop_back();
            auto it = dsts_of.find(v);
            if (it == dsts_of.end()) continue;
            for (const std::string& d : it->second)
                if (can_be_zero.insert(d).second) zq.push_back(d);
        }
        // the type a destination WILL have: another branch's pending re-type
        // (prim→WIDER can make it `double`) wins over its current type
        std::unordered_map<const IRForm*, std::string> pending;
        for (auto& [var, t] : retypes) pending[var] = t;
        auto type_of = [&](const std::string& vid) -> std::string {
            auto dit = defs_of.find(vid);
            if (dit == defs_of.end() || dit->second.empty()) {
                // a parameter never written has no defs: its DECLARED type
                // (a `move vX, pF` source is a float)
                auto dp = declared_params.find(vid);
                return dp != declared_params.end() ? dp->second : std::string{};
            }
            auto vit = dit->second[0]->var_map.find(vid);
            if (vit == dit->second[0]->var_map.end() || !vit->second) return {};
            auto pt = pending.find(vit->second.get());
            return pt != pending.end() ? pt->second : vit->second->get_type();
        };
        auto keeps = [&](const std::string& src, const std::string& dst) {
            const std::string& w = fp_retypes.at(src).second;
            auto d = fp_retypes.find(dst);
            if (d != fp_retypes.end()) return d->second.second == w;
            if (type_of(dst) == w) return true;
            if (nonfp_prim.count(dst) || !nonfp_use.count(dst) ||
                can_be_zero.count(src))
                return false;
            // and only when the destination has a REFERENCE arm — a def that is
            // a `move-object` or not a move at all — which is what an unsplit
            // register looks like; a destination fed by plain moves alone
            // holds nothing but the float, so its reference use is ill-typed
            // input and the source is dropped
            auto dd = defs_of.find(dst);
            if (dd == defs_of.end()) return false;
            for (IRForm* d : dd->second) {
                auto* mv = dynamic_cast<MoveExpression*>(d);
                if (!mv || mv->move_kind() == MoveKind::Object) return true;
            }
            return false;
        };
        // first ADOPT forward: a destination with no non-float use whose defs
        // are all W-valued is a float too (`fp_retypable` is the same proof a
        // seed passes, minus the use evidence the move supplies) — the forward
        // twin of the backwards propagation. Without it a source moved on into
        // a plain carrier register was dropped (`ArcCurveFit$Arc.buildTable`).
        {
            std::vector<std::string> q;
            for (auto& [v, e] : fp_retypes) q.push_back(v);
            std::sort(q.begin(), q.end());
            while (!q.empty()) {
                const std::string src = std::move(q.back());
                q.pop_back();
                auto it = dsts_of.find(src);
                if (it == dsts_of.end() || !fp_retypes.count(src)) continue;
                const std::string w = fp_retypes.at(src).second;
                for (const std::string& dst : it->second) {
                    if (fp_retypes.count(dst) || type_of(dst) == w) continue;
                    auto dd = defs_of.find(dst);
                    if (dd == defs_of.end() || dd->second.empty()) continue;
                    auto dv = dd->second[0]->var_map.find(dst);
                    if (dv == dd->second[0]->var_map.end() || !dv->second)
                        continue;
                    if (!fp_retypable(dst, dv->second.get(), dd->second, w))
                        continue;
                    fp_retypes[dst] = {dv->second.get(), w};
                    q.push_back(dst);
                }
            }
        }
        // then DROP to a fixpoint: every move must end with the SAME width on
        // both sides. The width a side WILL have is its float candidate's, or
        // else its (pending) type when that is `F`/`D`.
        auto width_of = [&](const std::string& v) -> std::string {
            auto f = fp_retypes.find(v);
            if (f != fp_retypes.end()) return f->second.second;
            std::string t = type_of(v);
            return (t == "F" || t == "D") ? t : std::string{};
        };
        std::vector<std::string> dropped;
        auto drop = [&](const std::string& v) {
            if (fp_retypes.erase(v)) dropped.push_back(v);
        };
        auto check = [&](const std::string& src, const std::string& dst) {
            const std::string ws = width_of(src), wd = width_of(dst);
            if (ws == wd) return;
            if (!ws.empty() && wd.empty()) {
                // a float moved into a destination that stays non-W
                if (fp_retypes.count(src) && !keeps(src, dst)) drop(src);
            } else if (ws.empty() && !wd.empty()) {
                // a destination typed W whose value comes from a source that
                // stays non-W: `float v0 = v1` would WIDEN v1's int bits
                drop(dst);
            } else {  // F against D: no single width
                drop(src);
                drop(dst);
            }
        };
        // a float ARITHMETIC def is a value edge too, one-way: a W operand
        // whose result version stays non-W renders `int v2 = (- v0)` with a
        // float `v0` (a delta review found it by construction and by fuzz). The
        // other way round is not new — a W result over a non-W operand renders
        // exactly as it did before this pass.
        std::unordered_map<std::string, std::vector<std::string>> ops_of;
        for (auto& [op, res] : fp_arith) ops_of[res].push_back(op);
        auto check_arith = [&](const std::string& op, const std::string& res) {
            if (!width_of(op).empty() && width_of(res).empty()) drop(op);
        };
        for (auto& [dst, src] : fp_moves) check(src, dst);
        for (auto& [op, res] : fp_arith) check_arith(op, res);
        while (!dropped.empty()) {
            const std::string x = std::move(dropped.back());
            dropped.pop_back();
            if (auto it = srcs_into.find(x); it != srcs_into.end())
                for (const std::string& src : it->second) check(src, x);
            if (auto it = dsts_of.find(x); it != dsts_of.end())
                for (const std::string& dst : it->second) check(x, dst);
            if (auto it = ops_of.find(x); it != ops_of.end())
                for (const std::string& op : it->second) check_arith(op, x);
        }
        // apply in a FIXED order: fp_retypes is keyed by vid in an unordered
        // map, and each Variable is written once, so order cannot change the
        // result — sorted anyway so no future edit can make it matter
        std::vector<std::string> keys;
        std::unordered_set<const IRForm*> won;
        for (auto& [v, e] : fp_retypes) {
            keys.push_back(v);
            won.insert(e.first);
        }
        std::sort(keys.begin(), keys.end());
        // a surviving float candidate replaces any other branch's verdict on
        // the same Variable, so one Variable is never written twice
        retypes.erase(std::remove_if(retypes.begin(), retypes.end(),
                                     [&](const auto& r) {
                                         return won.count(r.first) != 0;
                                     }),
                      retypes.end());
        for (const std::string& v : keys)
            retypes.emplace_back(fp_retypes[v].first, fp_retypes[v].second);
    }
    for (auto& [var, t] : retypes) var->set_type(t);

    // dexllm#94 — NARROW INTEGRAL typing as a FORWARD DATAFLOW over moves.
    //
    // A Dalvik register's narrow integral type (boolean / byte / short / char /
    // int) is not decided by one def: a plain `move` copies its source's value,
    // and a bitwise `and`/`or`/`xor` of booleans is how d8 writes `flag |=
    // cond`. DAD types each version alone — from the register's last write, or
    // (since dexllm#94 trusts a `move-result`) from its own def — so typing one
    // end of a move right exposes the stale other end (`boolean v7_7 = isX();
    // … v16_0 = v7_7` with `int v16_0`), and a version with several defs
    // picks by def ORDER.
    //
    // Here each version's type is the join ART's verifier uses
    // (RegType::Merge) over what FLOWS INTO it: its own producers, and the
    // types of the versions it is moved or bitwise-combined FROM:
    //   B ∪ S = S; any other disagreement among B/S/C/I = I; Z ∪ non-Z = I
    //   a bitwise result is Z when every operand is Z, else I (Java promotes
    //     `byte | 1` to int)
    //   a constant — and a version whose every def is a constant — is untyped
    //     in Dalvik: NEUTRAL, widening to I only when a value does not fit
    //     (a 0/1 fits Z)
    // and a `Z` is refused (→ I) at a version used where Java needs a number:
    // an arithmetic / unary operand, an ordered comparison, an index or size,
    // a non-boolean primitive argument / field / element.
    //
    // FORWARD, not a union, and the direction is the point: a move copies the
    // source's value at that point, so the DESTINATION'S uses say nothing about
    // the source. A union-by-component first cut let `move v4, v3` (a loop
    // counter starting from a `const/4 v3, 0` that later holds a boolean)
    // impose the counter's int uses on the boolean — 196 corpus lines worse.
    //
    // It runs AFTER every other branch's re-type is applied, so it reads final
    // types: a source a cascade branch has just turned from a stale reference
    // into an `int` is read as an `int`. A version is left ALONE when it is not
    // a narrow integral, is a parameter (its Variable carries the signature —
    // a parameter SOURCE contributes its declared type), when anything flowing
    // into it is not a narrow integral (a wide/float/reference value: another
    // branch's conflation), or when nothing typed flows in at all (constants
    // only — the dexllm#86 / #88 passes decide those from their uses).
    //
    // TERMINATES: types only rise in a lattice of height 3 (⊥ < Z,B,C < S < I),
    // so each version changes at most three times; the round cap is a work
    // backstop for a crafted input, not needed for correctness.
    {
        auto is_nint = [](const std::string& t) {
            return t.size() == 1 &&
                   std::string("ZBSCI").find(t[0]) != std::string::npos;
        };
        auto is_bitwise = [](const std::string& op) {
            return op == "|" || op == "&" || op == "^";
        };
        auto join = [](const std::string& a, const std::string& b) -> std::string {
            if (a.empty()) return b;
            if (b.empty() || a == b) return a;
            if (a == "Z" || b == "Z") return "I";
            const bool bs = (a == "B" || a == "S") && (b == "B" || b == "S");
            return bs ? "S" : "I";
        };
        auto fits = [](const std::string& w, int64_t v) {
            if (w == "Z") return v == 0 || v == 1;
            if (w == "B") return v >= -128 && v <= 127;
            if (w == "S") return v >= -32768 && v <= 32767;
            if (w == "C") return v >= 0 && v <= 65535;
            return true;
        };
        // One input to a version: a typed producer, a constant, a source
        // version (a move), or a bitwise def over several of those.
        struct In {
            std::string type;              // typed producer (incl. a param)
            std::vector<int64_t> consts;   // constants
            std::vector<std::string> srcs; // source versions
            bool bitwise = false;
            IRForm* at = nullptr;          // the defining instruction
        };
        struct Node {
            std::vector<In> ins;
            bool foreign = false;
        };
        std::unordered_map<std::string, Node> nodes;
        auto var_of = [&](const std::string& vid) -> IRForm* {
            auto it = defs_of.find(vid);
            if (it == defs_of.end() || it->second.empty()) return nullptr;
            auto v = it->second[0]->var_map.find(vid);
            return v == it->second[0]->var_map.end() ? nullptr : v->second.get();
        };
        // add one operand (of a move or a bitwise def) to `in`
        auto operand = [&](In& in, IRForm* f, const std::string& id) -> bool {
            if (auto* c = dynamic_cast<Constant*>(f)) {
                if (!is_nint(c->get_type())) return false;
                in.consts.push_back(c->get_int_value());
                return true;
            }
            if (dynamic_cast<Param*>(f)) {
                auto dp = declared_params.find(id);
                if (dp == declared_params.end() || !is_nint(dp->second)) return false;
                in.type = join(in.type, dp->second);
                return true;
            }
            if (f && f->is_ident() && defs_of.count(id)) {
                in.srcs.push_back(id);
                return true;
            }
            return false;
        };
        for (auto& [vid, dvec] : defs_of) {
            Node& nd = nodes[vid];
            for (IRForm* d : dvec) {
                auto r = d->get_rhs();
                IRForm* rf = (!r.empty() && r[0]) ? r[0].get() : nullptr;
                In in;
                in.at = d;
                bool ok = rf != nullptr;
                if (!ok) {
                } else if (auto* mv = dynamic_cast<MoveExpression*>(d)) {
                    auto* rv = dynamic_cast<Variable*>(rf);
                    if (rv && rv->invoke_result) {
                        // a call result is typed by its call; a reference or
                        // wide result is not this pass's business (foreign)
                        in.type = rf->get_type();
                        ok = is_nint(in.type);
                    }
                    else if (mv->move_kind() == MoveKind::Plain)
                        ok = operand(in, rf, mv->rhs_id());
                    else ok = false;                    // wide / object
                } else if (auto* be = dynamic_cast<BinaryExpression*>(rf);
                           be && is_bitwise(be->op())) {
                    in.bitwise = true;
                    for (const std::string& id : {be->arg1_id(), be->arg2_id()}) {
                        auto vm = be->var_map.find(id);
                        if (vm == be->var_map.end() || !vm->second ||
                            !operand(in, vm->second.get(), id)) { ok = false; break; }
                    }
                } else if (auto* c = dynamic_cast<Constant*>(rf)) {
                    ok = is_nint(c->get_type());
                    if (ok) in.consts.push_back(c->get_int_value());
                } else if (rf->is_ident()) {
                    // MaterializeNarrowParams made this an `int`, as the parameter
                    // is too narrow for it.
                    ok = dynamic_cast<Param*>(rf) && operand(in, rf, rf->Vid());
                    if (ok) in.type = "I";
                } else {
                    in.type = rf->get_type();
                    ok = is_nint(in.type);
                }
                if (!ok) { nd.foreign = true; break; }
                nd.ins.push_back(std::move(in));
            }
        }
        // The uses that rule out `Z` — Java needs a number there — as
        // (version, instruction) POSITIONS: the int-required and non-boolean
        // primitive positions the collection loop recorded (`num_pos`), plus
        // an arithmetic / unary operand and an ordered comparison. Bitwise
        // operands and `==`/`!=` are deliberately not among them.
        std::unordered_map<std::string, std::vector<IRForm*>> z_pos = num_pos;
        std::unordered_map<IRForm*, int> loc_of;
        for (NodeBase* n : graph.nodes) {
            for (auto& [loc, ins] : LocWithIns(n)) {
                if (!ins) continue;
                loc_of[ins.get()] = loc;
                std::vector<IRForm*> forms{ins.get()};
                auto rhs = ins->get_rhs();
                if (!rhs.empty() && rhs[0]) forms.push_back(rhs[0].get());
                auto at = [&](const std::string& v) {
                    if (!v.empty()) z_pos[v].push_back(ins.get());
                };
                for (IRForm* f : forms) {
                    if (auto* be = dynamic_cast<BinaryExpression*>(f)) {
                        if (!is_bitwise(be->op()) && be->op() != "instanceof") {
                            at(be->arg1_id());
                            at(be->arg2_id());
                        }
                    } else if (auto* ue = dynamic_cast<UnaryExpression*>(f)) {
                        at(ue->arg_id());
                    } else if (auto* cz = dynamic_cast<ConditionalZExpression*>(f)) {
                        const std::string& op = cz->op();
                        if (op != "==" && op != "!=") at(cz->arg_id());
                    } else if (auto* ce = dynamic_cast<ConditionalExpression*>(f)) {
                        const std::string& op = ce->op();
                        if (op != "==" && op != "!=") {
                            at(ce->arg1_id());
                            at(ce->arg2_id());
                        }
                    } else if (auto* ri = dynamic_cast<ReturnInstruction*>(f)) {
                        // returned from a method whose return type is a
                        // number: the counterpart of dexllm#86's `Z` return
                        if (ri->arg() && !ret_type.empty() && ret_type != "Z")
                            at(*ri->arg());
                    }
                }
            }
        }
        // A position does NOT rule out `Z` when the only value reaching it is
        // one constant: that is the Dalvik register's type AT THAT POINT (ART
        // types a register per instruction, not per version), and the
        // constant is what is rendered there — `const/4 v4, 0` passed to
        // `performShortcut(…, I)` and the same register later holding the
        // `Z` result that is returned (`ToolbarActionBar.onKeyShortcut`).
        auto lone_const_at = [&](const std::string& vid, IRForm* ins) {
            auto lit = loc_of.find(ins);
            return lit != loc_of.end() &&
                   OnlyAConstantReaches(graph, ud, vid, lit->second);
        };
        // The value of that lone constant, for the forward transfer.
        auto lone_const_value = [&](const std::string& vid,
                                    IRForm* ins) -> std::optional<int64_t> {
            if (!lone_const_at(vid, ins)) return std::nullopt;
            auto it = ud->find(VarLocKey{vid, loc_of.at(ins)});
            auto* c = dynamic_cast<Constant*>(
                graph.get_ins_from_loc(it->second[0])->get_rhs()[0].get());
            return c->get_int_value();
        };
        // dexllm#100 — a bitwise operand and a side of `==` / `!=` rule `Z` out
        // when the OTHER side is a number whatever this pass decides: a
        // non-boolean parameter, a constant other than 0/1, or a version one
        // of whose own producers is a number. Fixed before the dataflow
        // starts, so the transfer stays monotone.
        auto numeric = [&](IRForm* f, const std::string& id, IRForm* ins) {
            if (!f) return false;
            if (auto* c = dynamic_cast<Constant*>(f))
                return is_nint(c->get_type()) && !fits("Z", c->get_int_value());
            if (dynamic_cast<Param*>(f)) {
                auto dp = declared_params.find(id);
                return dp != declared_params.end() && is_nint(dp->second) &&
                       dp->second != "Z";
            }
            if (auto c = lone_const_value(id, ins)) return !fits("Z", *c);
            auto nd = nodes.find(id);
            if (nd == nodes.end() || nd->second.foreign) return false;
            for (const In& in : nd->second.ins) {
                if (!in.type.empty() && in.type != "Z" && !in.bitwise) return true;
                if (!in.bitwise)
                    for (int64_t c : in.consts)
                        if (!fits("Z", c)) return true;
            }
            return false;
        };
        for (NodeBase* n : graph.nodes) {
            for (auto& [loc, ins] : LocWithIns(n)) {
                if (!ins) continue;
                std::vector<IRForm*> forms{ins.get()};
                auto rhs = ins->get_rhs();
                if (!rhs.empty() && rhs[0]) forms.push_back(rhs[0].get());
                for (IRForm* f : forms) {
                    std::string op, x, y;
                    if (auto* be = dynamic_cast<BinaryExpression*>(f)) {
                        op = be->op(), x = be->arg1_id(), y = be->arg2_id();
                    } else if (auto* ce = dynamic_cast<ConditionalExpression*>(f)) {
                        op = ce->op(), x = ce->arg1_id(), y = ce->arg2_id();
                    }
                    if (!is_bitwise(op) && op != "==" && op != "!=") continue;
                    auto side = [&](const std::string& id) -> IRForm* {
                        auto it = f->var_map.find(id);
                        return it == f->var_map.end() ? nullptr : it->second.get();
                    };
                    const bool nx = numeric(side(x), x, ins.get());
                    const bool ny = numeric(side(y), y, ins.get());
                    if (ny && !x.empty()) z_pos[x].push_back(ins.get());
                    if (nx && !y.empty()) z_pos[y].push_back(ins.get());
                }
            }
        }
        auto z_forbidden = [&](const std::string& vid) {
            auto it = z_pos.find(vid);
            if (it == z_pos.end()) return false;
            for (IRForm* ins : it->second)
                if (!lone_const_at(vid, ins)) return true;
            return false;
        };
        // A version that is not a narrow integral (or is a parameter) neither
        // takes a type here nor gives one: a move out of it is foreign.
        auto eligible = [&](const std::string& vid) {
            IRForm* v = var_of(vid);
            return v && !dynamic_cast<Param*>(v) && is_nint(v->get_type());
        };
        std::unordered_map<std::string, std::string> ty;   // computed type
        std::unordered_set<std::string> bad;               // foreign inflow
        for (auto& [vid, nd] : nodes)
            if (nd.foreign || !eligible(vid)) bad.insert(vid);
        // Every fixpoint below is a WORKLIST over the move/bitwise edges, not
        // a round-robin over all versions: a round-robin resolves one link of
        // a chain per round, so it is quadratic on a long chain and, under a
        // round cap, stops part-way and leaves the two ends of a move with
        // different types (a 300-diamond ladder came out half `boolean`, half
        // `int`). Each transfer below is monotone over a finite lattice, so
        // the worklist reaches the same least fixpoint in any order — the
        // answer does not depend on the map's iteration order — and every
        // version is re-evaluated only when an input of it moved.
        std::vector<std::string> order;
        order.reserve(nodes.size());
        for (auto& [vid, nd] : nodes) order.push_back(vid);
        std::sort(order.begin(), order.end());
        std::unordered_map<std::string, std::vector<std::string>> users;
        for (const std::string& vid : order)
            for (const In& in : nodes[vid].ins)
                for (const std::string& sv : in.srcs) users[sv].push_back(vid);
        // a type a version must at least have, from outside the forward
        // transfer (the consistency closure below)
        std::unordered_map<std::string, std::string> floor_ty;
        // the constant-like sources the assignment step below typed FROM a
        // destination (dest -> sources). When that destination later rises,
        // so must they, or the move between them stops type-checking
        // (`boolean v3 = false; … int v2; … v2 = v3`).
        std::unordered_map<std::string, std::vector<std::string>> typed_from;
        auto forward = [&](std::deque<std::string> work) {
            std::unordered_set<std::string> queued(work.begin(), work.end());
            auto push_users = [&](const std::string& vid) {
                auto u = users.find(vid);
                if (u == users.end()) return;
                for (const std::string& w : u->second)
                    if (queued.insert(w).second) work.push_back(w);
            };
            while (!work.empty()) {
                const std::string vid = work.front();
                work.pop_front();
                queued.erase(vid);
                if (bad.count(vid)) continue;
                const Node& nd = nodes[vid];
                std::string t;
                std::vector<int64_t> consts;
                bool taint = false;
                // A plain move whose only reaching def is a constant carries
                // that CONSTANT: RegisterPropagation renders the literal
                // there, and the source version may be an `int` elsewhere —
                // d8 parks one `const/4 v7, 0` and moves it into every slot of
                // a SafeParcelable reader, so joining `ty[v7]` demoted a
                // boolean slot to `int` (adversarial review, weardrawers
                // `zzbgr`). The source's TYPE is still the only hint when no
                // input decides one (`ToolbarActionBar.onKeyShortcut`: a flag
                // whose two defs are both moves of lone constants). Which case
                // applies is decided by the node's SHAPE, never by what has
                // resolved so far, so the transfer stays monotone.
                bool decides = false;
                for (const In& in : nd.ins) {
                    decides = decides || !in.type.empty() || in.bitwise;
                    if (!in.bitwise)
                        for (const std::string& sv : in.srcs)
                            decides = decides || !lone_const_at(sv, in.at);
                }
                for (const In& in : nd.ins) {
                    std::string it = in.type;
                    std::vector<int64_t> lone;
                    for (const std::string& sv : in.srcs) {
                        if (!in.bitwise)
                            if (auto c = lone_const_value(sv, in.at)) {
                                lone.push_back(*c);
                                if (decides) continue;
                            }
                        if (bad.count(sv)) { taint = true; break; }
                        it = join(it, ty[sv]);   // ⊥ (empty) is neutral
                    }
                    if (taint) break;
                    if (in.bitwise) {
                        // operands not resolved yet (⊥): no contribution yet.
                        // Deciding now would make it `I` (a constant is
                        // there), and the monotone join could never bring it
                        // back to `Z` — UNLESS a constant already rules `Z`
                        // out (`v | 2`): then it is `I` whatever the operands
                        // turn out to be, and deferring could leave it
                        // deferred for good, so a `Z` version stamped its node
                        // `Z` with a 2 in it (hack-gate review).
                        bool non_z_const = false;
                        for (int64_t c : in.consts)
                            non_z_const = non_z_const || !fits("Z", c);
                        if (it.empty() && !in.srcs.empty() && !non_z_const)
                            continue;
                        // Z only when every operand is Z (constants 0/1 fit)
                        bool z = it == "Z";
                        for (int64_t c : in.consts) z = z && fits("Z", c);
                        if (!it.empty() || !in.consts.empty())
                            it = z ? std::string("Z") : std::string("I");
                    } else {
                        consts.insert(consts.end(), in.consts.begin(),
                                      in.consts.end());
                        consts.insert(consts.end(), lone.begin(), lone.end());
                    }
                    t = join(t, it);
                }
                if (taint) { bad.insert(vid); push_users(vid); continue; }
                if (auto f = floor_ty.find(vid); f != floor_ty.end())
                    t = join(t, f->second);
                if (t.empty()) continue;                 // constants only
                // widen to the narrowest type that holds every constant —
                // `byte` + 200 is `short`, as ART merges it. Jumping straight
                // to `int` made the answer depend on whether a source had
                // reached `byte` or `short` first.
                for (int64_t c : consts)
                    if (!fits(t, c)) t = (t == "B" && fits("S", c)) ? "S" : "I";
                if (t == "Z" && z_forbidden(vid)) t = "I";
                // monotone: never move back down
                const std::string j = join(ty[vid], t);
                if (j != ty[vid]) {
                    ty[vid] = j;
                    push_users(vid);
                    if (auto tf = typed_from.find(vid); tf != typed_from.end())
                        for (const std::string& sv : tf->second)
                            if (join(ty[sv], j) != ty[sv]) {
                                floor_ty[sv] = join(floor_ty[sv], j);
                                if (queued.insert(sv).second) work.push_back(sv);
                            }
                }
            }
        };
        forward(std::deque<std::string>(order.begin(), order.end()));
        // A version whose every def is a constant has no type of its own, so
        // the forward pass leaves it. When its ONLY uses are plain moves into
        // versions that all ended with one type T and its values fit T, it is
        // a T: `int v2 = 1; … v2 = 0; … boolean v1_1 = v2` is the shape
        // (SwitchCompat.stopDrag) — d8 parks a 0/1 in a register and moves it
        // into the flag. Any other use (an arithmetic operand, an argument)
        // leaves it as it is: those uses are what the version answers to — all
        // but a use that only that one constant reaches, which is rendered as
        // the literal (`if-ne v1, v2` right after `const/4 v2, 1`).
        {
            std::unordered_map<std::string, int> uses;
            for (NodeBase* n : graph.nodes) {
                for (auto& [loc, ins] : LocWithIns(n)) {
                    if (!ins) continue;
                    auto uv = ins->get_used_vars();
                    std::sort(uv.begin(), uv.end());
                    uv.erase(std::unique(uv.begin(), uv.end()), uv.end());
                    for (const std::string& u : uv)
                        if (!lone_const_at(u, ins.get())) ++uses[u];
                }
            }
            // a version only moves into dead versions read is dead itself: the
            // dead-code pass has yet to run, and such a destination has no type
            // to agree on (dexllm#104)
            std::unordered_set<std::string> dead;
            {
                auto live = uses;
                std::vector<std::string> work;
                for (const std::string& vid : order)
                    if (live[vid] == 0) work.push_back(vid);
                while (!work.empty()) {
                    const std::string vid = work.back();
                    work.pop_back();
                    if (!dead.insert(vid).second) continue;
                    for (const In& in : nodes[vid].ins)
                        for (const std::string& sv : in.srcs)
                            if (!lone_const_at(sv, in.at) && --live[sv] == 0)
                                work.push_back(sv);
                }
            }
            // where the source's value is a lone constant the move renders as
            // the literal (`move v0, v4` right after `const/4 v4, 0`), so that
            // destination's type is no claim on the source either
            std::unordered_map<std::string, std::vector<std::string>> into, from;
            for (const std::string& vid : order)
                for (const In& in : nodes[vid].ins)
                    if (dead.count(vid)) {
                        for (const std::string& sv : in.srcs)
                            if (!lone_const_at(sv, in.at)) --uses[sv];
                    } else if (!in.bitwise)
                        for (const std::string& sv : in.srcs)
                            if (!lone_const_at(sv, in.at)) {
                                into[sv].push_back(vid);
                                from[vid].push_back(sv);
                            }
            // CONSTANT-LIKE: every def is a constant or a plain move out of
            // another constant-like version (a 0/1 parked in one register,
            // moved through a second, then into the flag) — its values are the
            // constants that can reach it. Only whether they FIT a width is
            // ever asked, and every width is an interval, so the RANGE of the
            // values is the whole answer: a list of them doubles at every
            // diamond of a move ladder (a 28-level one took 4 GB).
            struct Range { int64_t lo, hi; };
            std::unordered_map<std::string, Range> cvals;
            {
                std::deque<std::string> work(order.begin(), order.end());
                while (!work.empty()) {
                    const std::string vid = work.front();
                    work.pop_front();
                    const Node& nd = nodes[vid];
                    if (bad.count(vid) || !ty[vid].empty() || nd.ins.empty() ||
                        cvals.count(vid))
                        continue;
                    bool ok = true, any = false;
                    Range r{0, 0};
                    auto add = [&](int64_t lo, int64_t hi) {
                        if (!any) { r = {lo, hi}; any = true; return; }
                        r.lo = std::min(r.lo, lo);
                        r.hi = std::max(r.hi, hi);
                    };
                    for (const In& in : nd.ins) {
                        if (!in.type.empty() || in.bitwise) { ok = false; break; }
                        for (int64_t c : in.consts) add(c, c);
                        for (const std::string& sv : in.srcs) {
                            auto c = cvals.find(sv);
                            if (c == cvals.end()) { ok = false; break; }
                            add(c->second.lo, c->second.hi);
                        }
                        if (!ok) break;
                    }
                    if (!ok || !any) continue;
                    cvals[vid] = r;
                    // a user may now have every source resolved
                    if (auto u = users.find(vid); u != users.end())
                        for (const std::string& w : u->second) work.push_back(w);
                }
            }
            auto range_fits = [&](const std::string& t, const Range& r) {
                return fits(t, r.lo) && fits(t, r.hi);
            };
            // assign each constant-like version the type its destinations
            // agree on; setting one may complete the agreement for a version
            // that moves INTO it, so those are re-examined
            {
                std::deque<std::string> work;
                for (const std::string& vid : order)
                    if (cvals.count(vid)) work.push_back(vid);
                while (!work.empty()) {
                    const std::string vid = work.front();
                    work.pop_front();
                    if (!ty[vid].empty()) continue;
                    auto it = into.find(vid);
                    if (it == into.end()) continue;
                    std::string t;
                    bool agree = true;
                    for (const std::string& d : it->second) {
                        if (bad.count(d) || ty[d].empty() ||
                            (!t.empty() && ty[d] != t)) {
                            agree = false; break;
                        }
                        t = ty[d];
                    }
                    if (!agree || t.empty()) continue;
                    // a use that is not a move is a claim too — except, for
                    // `Z`, one that does not rule `Z` out (an `== 0` test)
                    if (static_cast<int>(it->second.size()) < uses[vid] &&
                        (t != "Z" || z_forbidden(vid)))
                        continue;
                    if (!range_fits(t, cvals[vid])) continue;
                    ty[vid] = t;
                    for (const std::string& d : it->second)
                        typed_from[d].push_back(vid);
                    if (auto f = from.find(vid); f != from.end())
                        for (const std::string& sv : f->second)
                            if (cvals.count(sv)) work.push_back(sv);
                }
            }
            // A source left ⊥ that is NOT constant-like (a cycle of
            // constant-only versions: neither step can start it) keeps the
            // type it already has, so a version it flows into must agree with
            // THAT (ConstraintWidgetContainer.layout: otherwise the
            // destination becomes `boolean` beside the `int` source it is
            // assigned from). A constant-like source is its constants
            // (neutral when they fit), and a move of a lone constant is
            // rendered as the literal — no claim either way. A ⊥ source stays
            // ⊥ from here on, so this is one pass; what it raises is then
            // carried FORWARD to everything the raised version flows into, or
            // a demoted flag would leave `boolean w = v` behind it.
            std::deque<std::string> raised;
            for (const std::string& vid : order) {
                if (bad.count(vid) || ty[vid].empty()) continue;
                // One pass is enough: a join only WIDENS the values a type
                // admits (B+S=S, anything else is I), so a second pass would
                // only re-join what this one joined. A constant-like source is
                // skipped when its constants fit ty[vid] itself — never the
                // partial `t`, or the answer would follow the ORDER of the
                // version's defs (delta review: `short v0 = v5`, `int v5`).
                std::string t;
                for (const In& in : nodes[vid].ins)
                    for (const std::string& sv : in.srcs) {
                        if (bad.count(sv) || !ty[sv].empty()) continue;
                        if (!in.bitwise && lone_const_at(sv, in.at)) continue;
                        if (auto cv = cvals.find(sv);
                            cv != cvals.end() && uses[sv] <= 1 &&
                            range_fits(ty[vid], cv->second))
                            continue;
                        IRForm* sf = var_of(sv);
                        std::string st = sf ? sf->get_type() : std::string("I");
                        if (!is_nint(st) || (in.bitwise && st != "Z")) st = "I";
                        t = join(t, st);
                    }
                if (t.empty() || join(ty[vid], t) == ty[vid]) continue;
                floor_ty[vid] = t;
                raised.push_back(vid);
            }
            if (!raised.empty()) forward(std::move(raised));
        }
        for (auto& [vid, t] : ty) {
            if (t.empty() || bad.count(vid)) continue;
            IRForm* v = var_of(vid);
            if (v && v->get_type() != t) v->set_type(t);
            // A `Z` version's bitwise defs ARE boolean expressions: DAD types a
            // bitwise node by its opcode (`I`), so record the result type on
            // the node itself, where both emitters read it (a 0/1 operand is
            // then `false`/`true`; an `if-eqz` on it is `!x`). Only a `Z`
            // version gets this, so `return (b ^ 1)` from an `int` method —
            // where the return rules `Z` out — keeps its number.
            if (t != "Z") continue;
            for (const In& in : nodes[vid].ins) {
                if (!in.bitwise || !in.at) continue;
                auto r = in.at->get_rhs();
                if (r.empty() || !r[0]) continue;
                if (auto* be = dynamic_cast<BinaryExpression*>(r[0].get()))
                    if (is_bitwise(be->op())) be->type = "Z";
            }
        }
    }
    // MOVE-OPCODE ground truth (beyond-DAD) — a SEPARATE fixpoint pass AFTER the
    // cascade/mirror retypes are applied, so it reads FINAL types. A single-def
    // version whose def is a MoveExpression carries the KIND of the moved value
    // in the Dalvik opcode (move-object → reference, move/-wide → primitive).
    // When the DECLARED type contradicts that kind the register was reused and
    // DAD's last-write typed this version wrong (`int v3 = v24` where v24 is a
    // View via move-object; `Listener v4 = v1` where v1 is an int via move) — the
    // opcode is authoritative, so re-type the DEST to agree.
    //
    // Reads FINAL types (not the two-phase pre-mutation snapshot) — closes the
    // reviewer-found hole where a source independently re-typed by the cascade/
    // mirror would make `<Type> v = src` kind-INCONSISTENT (`ref v = primSrc`):
    // the guard `is_ref(st)` / `is_prim_desc(st)` now sees the source's settled
    // type. A BOUNDED FIXPOINT (iterate while changed, cap 32) converges a move
    // CHAIN — fixing the first `move-object` link makes the second link's source
    // a reference on the next round (a single pass would leave `int v2 = LFoo v1`
    // because v1 was still primitive when v2 was visited).
    //
    // ANTI-CONFLATION GUARDS (unchanged): the version must NOT also be used as
    // the contradicting kind — a direct use (`object_vids` — which includes
    // return/throw/ref-arg/ref-field-store via `record` — / `int_use_vids`) OR a
    // move-SOURCE of the contradicting opcode (`moveobj_src_vids` /
    // `moveprim_src_vids`). A prim-move DEST that is also a move-object source is
    // a GENUINE prim+ref conflation (no single Java type) and is left. On
    // VERIFIED dex the move opcode is ground truth (the verifier rejects a
    // move-object of a primitive, and a genuine primitive value stored via
    // aput-object / ref-cast); on lenient dex an uncovered object-use position
    // (aput-object / check-cast) is GIGO, matching the documented precedent.
    //
    // TERMINATION: each version's def is ONE move with ONE fixed opcode kind, so
    // a version can fire at most its single matching branch (move-object → the
    // →ref branch, needs cur_prim; move/-wide → the →prim branch, needs cur_ref)
    // and, once flipped, its cur no longer satisfies that branch — so EVERY
    // version re-types AT MOST ONCE. The fixpoint therefore converges in ≤(#move
    // versions) rounds regardless of the cap, and a pure move-cycle with no
    // ground-truth producer re-types nothing (is_ref/is_prim_desc never holds) →
    // no oscillation. The `round < 32` cap is a crafted-input WORK backstop (not
    // needed for correctness): a real move chain is ≤3 links (measured 0 added
    // lines OFF→ON on 188k+43k methods), so 32 always fully converges. A crafted
    // move-object chain LONGER than 32 links crossing a type-reuse boundary could
    // truncate at the frontier and leave one boundary `int vK+1 = LFoo vK` line —
    // deterministic (unseeded string-hash iteration + fixed cap), no crash, no
    // worse than DAD's baseline on that crafted input; same "no silent cap"
    // documented-GIGO posture as gt_budget / the emit-walk depth guard.
    // dexllm#94 — the WIDTH half of the same ground truth. A plain `move`
    // copies a 32-bit value, so a version every def of which is a plain `move`
    // cannot be `long`/`double`, nor `float` when its sources are all ints (or
    // the reverse). DAD types a move's DEST from the SOURCE register's type at
    // BUILD time, which a later reuse of that register can change
    // (`move/from16 v36, v1` built after `int-to-long v1` gives `long v36_2 =
    // v1_8` where `v1_8` is `getMode()`; `float v22 = v1_6` after a float reuse
    // of v1). Re-type to the sources' agreed FINAL type when its class differs;
    // sources that disagree leave the version as it is. Multi-def is allowed
    // here (unlike the kind branches) because every def carries the SAME proof.
    // The integral narrow types share one class: their distinctions belong to
    // the join and to dexllm#86's `Z` propagation, not to the move opcode.
    //
    // `move-wide` has no arm, deliberately. The first cut had one, and no
    // fixture or corpus input could make it fire: a version all of whose defs
    // are `move-wide` but typed 32-bit is, by argument rather than measurement,
    // the prim→WIDER branch's case (its defs resolve through the moves to one
    // wide width, and a wide value has no int-required use on verified Dalvik).
    // An arm no input reaches is an arm no mutant can guard.
    //
    // A version re-types at most once (`width_retyped`): with the int/float
    // class in the test, two versions that move into each other could
    // otherwise trade classes every round, so the bound is explicit rather than
    // a property of the widths, and the termination argument below holds.
    auto width_class = [](const std::string& t) -> char {
        if (t == "J") return 'j';
        if (t == "D") return 'd';
        if (t == "F") return 'f';
        return 'i';
    };
    std::unordered_set<std::string> width_retyped;
    auto move_width_type = [&](const std::vector<IRForm*>& dvec,
                               const std::string& cur) -> std::string {
        std::string agreed;
        for (IRForm* d : dvec) {
            auto* m = dynamic_cast<MoveExpression*>(d);
            if (!m || m->move_kind() != MoveKind::Plain) return {};
            auto r = m->get_rhs();
            if (r.empty() || !r[0]) return {};
            const std::string st = r[0]->get_type();
            if (!is_prim_desc(st)) return {};
            if (agreed.empty()) agreed = st;
            else if (width_class(st) != width_class(agreed)) return {};
            // dexllm#102: sources that agree on the CLASS but not the narrow
            // type (a `Z` flag and an `I` constant) join to `I`, as ART's
            // RegType::Merge does. Comparing exact strings here refused the
            // `{I, Z}` pair, and a destination SplitVariables had left a stale
            // `float` stayed one (Tx3gDecoder.decodeInitializationData:
            // `float v3_25 = 0f` stored into a `boolean` field) once #102 typed
            // one source `Z`. Nothing after this pass refines the `I` — the
            // narrow-integral pass has already run — so the caller below
            // decides `Z` itself when the destination is a boolean.
            else if (st != agreed) agreed = "I";
        }
        if (agreed.empty() || !is_prim_desc(cur)) return {};
        if (width_class(agreed) == 'j' || width_class(agreed) == 'd') return {};
        if (width_class(cur) == width_class(agreed)) return {};
        return agreed;
    };
    bool moved = true;
    for (int round = 0; moved && round < 32; ++round) {
        moved = false;
        for (auto& [vid, dvec] : defs_of) {
            if (dvec.empty()) continue;
            {
                auto wit = dvec[0]->var_map.find(vid);
                if (wit != dvec[0]->var_map.end() && wit->second &&
                    !width_retyped.count(vid)) {
                    std::string w =
                        move_width_type(dvec, wit->second->get_type());
                    // dexllm#102 review: the joined `I` of a destination that is
                    // a boolean (a `Z` use, no numeric/object use, every def
                    // 0/1-valued) is `Z` — the `Z` branch could not see it,
                    // because its type was still the stale wide one. Every
                    // source must already BE `Z` or render as its literal (a
                    // move only a constant reaches), so no `boolean d = intSrc`
                    // move can result.
                    if (w == "I" && bool_use_vids.count(vid) &&
                        !numeric_use(vid) && !object_vids.count(vid) &&
                        all_defs_boolean_valued(vid, dvec)) {
                        bool srcs_ok = true;
                        for (IRForm* d : dvec) {
                            const std::string sid = d->get_rhs()[0]->Vid();
                            auto md = move_dests.find(sid);
                            const bool flows =
                                md != move_dests.end() &&
                                std::find(md->second.begin(), md->second.end(),
                                          vid) != md->second.end();
                            if (flows && d->get_rhs()[0]->get_type() != "Z")
                                srcs_ok = false;
                        }
                        if (srcs_ok) w = "Z";
                    }
                    if (!w.empty()) {
                        width_retyped.insert(vid);
                        wit->second->set_type(w);
                        moved = true;
                        continue;
                    }
                }
            }
            if (dvec.size() != 1) continue;
            auto* mv = dynamic_cast<MoveExpression*>(dvec[0]);
            if (!mv) continue;
            auto vit = dvec[0]->var_map.find(vid);
            if (vit == dvec[0]->var_map.end() || !vit->second) continue;
            const std::string cur = vit->second->get_type();
            const bool cur_ref = is_ref(cur), cur_prim = is_prim_desc(cur);
            if (!cur_ref && !cur_prim) continue;
            auto srcr = mv->get_rhs();
            IRForm* src = (!srcr.empty() && srcr[0]) ? srcr[0].get() : nullptr;
            if (!src) continue;
            const std::string st = src->get_type();  // FINAL source type
            MoveKind mk = mv->move_kind();
            if (mk == MoveKind::Object && cur_prim && is_ref(st) &&
                !int_use_vids.count(vid) && !moveprim_src_vids.count(vid)) {
                vit->second->set_type(st);
                moved = true;
            } else if ((mk == MoveKind::Plain || mk == MoveKind::Wide) &&
                       cur_ref && is_prim_desc(st) &&
                       !object_vids.count(vid) && !moveobj_src_vids.count(vid)) {
                vit->second->set_type(st);
                moved = true;
            }
        }
    }
}

// Driver — DAD types every register version from the register's LAST write
// (orig_var.type), so a Dalvik register reused across incompatible types
// leaves its split versions mistyped. This corrects them at the VALUE/version
// level in two def-anchored passes (docs/type-inference-design.md).
void FixInitResultTypes(
    Graph& graph, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const ChainMap* ud) {
    FixAllocationResultTypes(graph);  // design §1: allocation ground truth
    InferCascadeTypes(graph, ret_type, declared_params, ud);  // §2/§3 + use-bound
}

// Beyond-DAD: a block before the entry for the copies of parameters and of
// `this`. The entry itself may be a loop header or stand in a `try`, and such a
// copy is neither repeated nor tried.
static BasicBlock* PrependEntry(Graph& graph) {
    NodeBase* entry = graph.entry;
    auto* pre = graph.MakeNode<StatementBlock>(entry->name + "-params",
                                               std::vector<IRFormPtr>{});
    pre->type.set_is_stmt(true);
    graph.add_edge(pre, entry);
    graph.entry = pre;
    graph.compute_rpo();
    return pre;
}

// Beyond-DAD: see dataflow.h. Materialise a reused receiver register as a local.
bool MaterializeReusedThis(Graph& graph,
                           std::unordered_map<int, IRFormPtr>& lvars,
                           int this_reg, const std::string& cls_name,
                           const std::string& ret_type, bool is_ctor,
                           const std::function<bool(std::string_view,
                                                    std::string_view)>&
                               is_assignable) {
    auto is_ref = [](const std::string& t) {
        return !t.empty() && (t.front() == 'L' || t.front() == '[');
    };
    // `sub <: super` via the injected class-hierarchy oracle, or exact-equality
    // when it is unset (conservative — a source without a hierarchy proves only
    // the trivial case, keeping every widening decision below sound).
    auto assignable = [&](const std::string& sub, const std::string& super) {
        return is_assignable ? is_assignable(sub, super) : sub == super;
    };
    if (is_ctor) return false;  // super()/this() uses the receiver specially

    // The receiver must still be a ThisParam: SplitVariables keeps an UNSPLIT
    // reuse as ThisParam (the buggy `this = X` case); a reuse it DID split was
    // already renamed to a fresh vN, so nothing to do there.
    auto tit = lvars.find(this_reg);
    if (tit == lvars.end() ||
        !dynamic_cast<ThisParam*>(tit->second.get())) return false;
    IRFormPtr this_param = tit->second;
    const std::string this_vid = "v" + std::to_string(this_reg);

    // ---- PHASE A: validate (NO mutation). Bail cleanly on any disqualifier so
    // the graph is never left half-rewritten. ------------------------------
    // The anchor is the single reference type a TYPED SINK pins the receiver's
    // value to: a `return this` (return type) or a reference arg `m(…, this, …)`
    // (the parameter type). Two differing sinks → bail (no common bound without a
    // full lattice). Sink/reassign blocks are recorded for the reaches-a-sink
    // proof below.
    std::string anchor;
    bool sink_conflict = false;
    std::unordered_set<NodeBase*> sink_blocks, reassign_blocks;
    auto note_sink = [&](const std::string& ty, NodeBase* blk) {
        if (!is_ref(ty)) return;
        sink_blocks.insert(blk);
        if (anchor.empty()) anchor = ty;
        else if (anchor != ty) sink_conflict = true;
    };
    bool reused = false, returned = false;
    // Reassignment rhs descriptors: a reference type, "" for the null constant,
    // or "!" for void / primitive / non-const (disqualifying).
    std::vector<std::string> reassign;
    // DEF-anchor tracking: is EVERY reassignment a `new C` of the SAME class C?
    bool all_alloc = true;
    std::string alloc_type;
    for (NodeBase* n : graph.rpo) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        for (const auto& ins : bb->ins) {
            if (!ins) continue;
            // SINK: `return this` → the method return type.
            if (dynamic_cast<ReturnInstruction*>(ins.get())) {
                for (const auto& u : ins->get_used_vars())
                    if (u == this_vid) { note_sink(ret_type, n);
                                         returned = true; break; }
            }
            // SINK: reference argument `m(…, this, …)` → the parameter type. The
            // receiver (base) of the invoke is a real-this read, NOT a sink. A
            // statement-level invoke is the RHS of an AssignExpression (every
            // opcode_ins handler wraps it), so inspect the rhs, not `ins`. (args↔
            // ptype are 1:1 via ParseParamsType; a size mismatch is skipped.)
            auto rr = ins->get_rhs();
            if (!rr.empty() && rr[0]) {
                if (auto* inv = dynamic_cast<InvokeInstruction*>(rr[0].get())) {
                    const auto& a = inv->args();
                    const auto& pt = inv->ptype();
                    if (a.size() == pt.size())
                        for (size_t i = 0; i < a.size(); ++i)
                            if (a[i] == this_vid) note_sink(pt[i], n);
                }
            }
            if (GetLhsKey(ins) != this_vid) continue;
            reused = true;
            reassign_blocks.insert(n);
            const std::string t =
                (!rr.empty() && rr[0]) ? rr[0]->get_type() : std::string{};
            // DEF-anchor: track whether this reassignment is a `new C` allocation
            // (new-instance / new-array) and whether all of them share one C.
            bool alloc = !rr.empty() && rr[0] &&
                         (dynamic_cast<NewInstance*>(rr[0].get()) ||
                          dynamic_cast<NewArrayExpression*>(rr[0].get()));
            if (alloc && is_ref(t)) {
                if (alloc_type.empty()) alloc_type = t;
                else if (alloc_type != t) all_alloc = false;
            } else {
                all_alloc = false;
            }
            if (is_ref(t)) { reassign.push_back(t); continue; }
            auto* c = !rr.empty() ? dynamic_cast<Constant*>(rr[0].get())
                                  : nullptr;
            reassign.push_back(
                (c && c->get_int_value() == 0 && t.size() == 1 &&
                 std::string("IZBSC").find(t) != std::string::npos)
                    ? std::string{}     // null reference
                    : std::string{"!"});  // void / primitive / non-const const
        }
    }
    if (!reused || sink_conflict) return false;

    // Is the entry `this` value ever read? Two reachability notions must BOTH be
    // clear (the materialisation rewrites `this` -> vX over graph.rpo, i.e. every
    // block reachable through NORMAL *and* EXCEPTION edges, so any this-read the
    // scan misses becomes an invalid `vX.m()` / use-before-def):
    //   (1) NORMAL def-clear: BFS from entry over normal successors, stopping at
    //       reassign blocks (they consume the entry value). A this-use in a
    //       reached block — or BEFORE the reassignment inside a reassign block —
    //       reads the entry value. rhs reads are checked BEFORE the LHS break: a
    //       reassignment whose OWN rhs reads the receiver (`this = new C[this]` —
    //       the array-size operand aliases the receiver register) reads the
    //       PRE-def (entry) value in the same instruction (verified dex rejects a
    //       reference array size; lenient load can reach here — declining keeps
    //       the claim true instead of emitting `C[] vX = new C[vX]`).
    //   (2) EXCEPTION: a catch handler observes the register at the THROW point,
    //       which is the entry `this` when the exception fires before the
    //       reassignment completes (the reassignment itself can throw). So a
    //       this-read in ANY `in_catch` handler or its (all-edge) downstream also
    //       reads the entry value, at ANY position (no reassign-stop). Without
    //       this the def-anchor drops the seed and corrupts a catch that still
    //       references `this` (adversarial-review finding).
    auto entry_this_read = [&]() -> bool {
        std::unordered_set<NodeBase*> normal;
        std::vector<NodeBase*> work{graph.entry};
        while (!work.empty()) {
            NodeBase* b = work.back();
            work.pop_back();
            if (!b || !normal.insert(b).second) continue;
            if (reassign_blocks.count(b)) continue;  // entry value consumed
            for (NodeBase* s : graph.sucs(b)) work.push_back(s);
        }
        // Exception-reachable closure: seed with every catch handler, follow all
        // edges (handler + downstream see the throw-point merge, incl. entry-this).
        std::unordered_set<NodeBase*> excpt;
        for (NodeBase* b : graph.rpo)
            if (b && b->in_catch) work.push_back(b);
        while (!work.empty()) {
            NodeBase* b = work.back();
            work.pop_back();
            if (!b || !excpt.insert(b).second) continue;
            for (NodeBase* s : graph.all_sucs(b)) work.push_back(s);
        }
        for (NodeBase* b : normal) {
            if (excpt.count(b)) continue;  // scanned fully below
            auto* bb = dynamic_cast<BasicBlock*>(b);
            if (!bb) continue;
            const bool is_reassign = reassign_blocks.count(b) != 0;
            for (const auto& ins : bb->ins) {
                if (!ins) continue;
                for (const auto& u : ins->get_used_vars())
                    if (u == this_vid) return true;
                if (is_reassign && GetLhsKey(ins) == this_vid) break;
            }
        }
        for (NodeBase* b : excpt) {  // catch-reachable: entry-this at any position
            auto* bb = dynamic_cast<BasicBlock*>(b);
            if (!bb) continue;
            for (const auto& ins : bb->ins) {
                if (!ins) continue;
                for (const auto& u : ins->get_used_vars())
                    if (u == this_vid) return true;
            }
        }
        return false;
    };

    // DEF-anchor: whenever EVERY reassignment is `new C` of one class C AND the
    // entry `this` value is never read, type vX = C (the exact allocation class)
    // and inject NO `vX = this` seed. This takes PRIORITY over any use-sink
    // anchor: the value genuinely IS a C, so every use — including a return/arg
    // sink — is exactly what the verified bytecode did with a `new C` register,
    // hence valid for a C-typed variable with NO framework-transitive subtype
    // proof (which the dex-only oracle cannot supply). E.g.
    // `this = new MarginLayoutParams; this(-1,-2); return this` returning
    // ViewGroup$LayoutParams: `C <: ret` holds only by the verifier, so the
    // use-sink path's reassign-assignability check `assignable(C, ret)` fails on
    // the dex-only oracle and bails — the def-anchor sidesteps it (vX = C exact,
    // and the dead seed's cls<:anchor up-cast is never emitted). The receiver is
    // pure scratch for the allocation (`this = new X(); this.<init>(); throw this`
    // OR `... ; return this`).
    //
    // Verified-bytecode dependency: soundness rests on the value at each use being
    // exactly what the (verified) bytecode did with a `new C` register. Under a
    // lenient load (VerifyInsns skipped) a hand-crafted `sink(this)` whose param
    // type is unrelated to C would emit `C vX = new C(); sink(vX)` with an
    // incompatible arg — but that input is already type-incompatible garbage, so
    // the output is uncompilable-in / uncompilable-out (no worse than DAD's
    // `this = new C`, cannot crash). A verified dex makes it unreachable.
    bool def_anchor = false;
    if (all_alloc && !alloc_type.empty() && !entry_this_read()) {
        anchor = alloc_type;
        def_anchor = true;
    } else if (anchor.empty()) {
        return false;  // no typed use-sink and not a clean allocation scratch
    }

    // Every reassignment must be assignable to the anchor (a subtype ok via the
    // hierarchy oracle) or the null constant — else `vX` (typed anchor) would
    // hold an incompatible value (the phi-web intermediate-use hazard). For the
    // def-anchor every reassignment is exactly `alloc_type == anchor`, so this
    // trivially passes.
    for (const auto& rt : reassign) {
        if (rt == "!") return false;                       // void / primitive
        if (!rt.empty() && !assignable(rt, anchor)) return false;
    }
    // cls_name <: anchor (the injected `<anchor> vX = this` up-cast) is proven by
    // EITHER the hierarchy oracle (cls's super/interface chain), OR the entry
    // `this` reaching an anchor sink through a reassignment-free CFG path (the
    // verifier then proves it — covering framework-transitive chains the dex-only
    // oracle cannot see). A reassign block CONSUMES the entry value, so it stops
    // the walk and a sink inside it is disqualified (conservative but sound).
    //
    // The pre-existing (v0.1.11) return-anchor trust ALSO passes — a `return this`
    // was already trusted to imply cls <: ret_type (0-manifest theoretical gap,
    // 4-reviewer-accepted), kept so the sound hierarchy/reachability additions
    // never REGRESS an already-emitted valid materialisation (a framework-
    // transitive `<Super> vX = this` the dex-only oracle can't prove and where
    // `this` never reaches the return). But that trust applies ONLY when the
    // anchor genuinely IS the reference return type: `returned` alone is set even
    // for a NON-reference `return <this_reg>` (a register-reuse artifact on
    // lenient dex), and if an ARG sink then supplies an unrelated anchor,
    // trusting `returned` would bless an unproven `<Unrelated> vX = this`
    // (adversarial-review CONFIRMED). So gate it on `is_ref(ret_type) && anchor ==
    // ret_type`; every other (arg-sink) case must use the sound proof below.
    // The def-anchor injects no `vX = this` seed, so there is no up-cast to
    // prove — skip the cls<:anchor gate entirely (entry value reaches no use).
    if (!def_anchor) {
        bool cls_ok = (returned && is_ref(ret_type) && anchor == ret_type) ||
                      assignable(cls_name, anchor);
        if (!cls_ok) {
            std::unordered_set<NodeBase*> reached;
            std::vector<NodeBase*> work{graph.entry};
            while (!work.empty()) {
                NodeBase* b = work.back();
                work.pop_back();
                if (!b || !reached.insert(b).second) continue;
                if (reassign_blocks.count(b)) continue;  // entry value consumed
                for (NodeBase* s : graph.sucs(b)) work.push_back(s);
            }
            for (NodeBase* sb : sink_blocks)
                if (reached.count(sb) && !reassign_blocks.count(sb)) {
                    cls_ok = true;
                    break;
                }
        }
        if (!cls_ok) return false;
    }

    // ---- PHASE B: mutate (all validation passed → atomic). ---------------
    // Fresh local vid beyond every existing lvars key (no collision; the stoi
    // passes that allocate vids already ran), typed as the return type.
    int fresh_reg = this_reg;
    for (const auto& [reg, var] : lvars) {
        (void)var;
        if (reg > fresh_reg) fresh_reg = reg;
    }
    ++fresh_reg;
    const std::string fresh_vid = "v" + std::to_string(fresh_reg);
    auto vX = std::make_shared<Variable>(fresh_vid);
    vX->set_type(anchor);
    lvars[fresh_reg] = vX;

    // Rewrite EVERY reference to the receiver → vX. Pre-RegisterPropagation the
    // IR is flat (each use is a direct operand), so per-instruction replace_lhs /
    // replace_var reaches all of them (every get_used_vars type has a working
    // replace_var; verified against the overrides).
    for (NodeBase* n : graph.rpo) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        for (const auto& ins : bb->ins) {
            if (!ins) continue;
            if (GetLhsKey(ins) == this_vid) ins->replace_lhs(vX);
            for (const auto& u : ins->get_used_vars()) {
                if (u == this_vid) { ins->replace_var(this_vid, vX); break; }
            }
        }
    }

    // Inject `vX = this` in a block before the entry — the sole remaining `this`.
    // vX is undeclared and its def now dominates every use from the entry, so
    // PlaceDeclarations lets this copy double as the inline declaration
    // (`<Ret> vX = this;`); DCE drops it when the receiver value is never read.
    // The receiver ThisParam type was CORRUPTED during Construct (each `this = X`
    // AssignExpression ctor did `this_param.set_type(X.get_type())`); restore it
    // to the class before it seeds the copy, and re-assert vX's return type after
    // the copy ctor (which re-propagates the — now restored — receiver type).
    //
    // The DEF-anchor path skips this: the entry value is never read, so vX is
    // fully defined by its `new C` reassignments — a `vX = this` seed would be
    // dead (and, being `C vX = this` with cls⊄C, invalid). vX's declaration is
    // then placed at its allocation def(s) by PlaceDeclarations.
    if (!def_anchor) {
        this_param->set_type(cls_name);
        PrependEntry(graph)->ins.push_back(
            std::make_shared<AssignExpression>(vX, this_param));
        vX->set_type(anchor);
    }
    return true;
}

// A call to `super(...)` or `this(...)`, which Java wants first in a constructor,
// and what runs after it alone. No `block` when the two cannot be told apart.
struct ConstructorCall {
    BasicBlock* block = nullptr;
    size_t index = 0;
    std::unordered_set<NodeBase*> after;
};

// Is `vid` the receiver of the constructor at `ins[i]` of `block`, on every path? d8
// moves it to a low register when there are many.
static bool HoldsThis(const Graph& graph, BasicBlock* block, size_t i, std::string vid) {
    std::set<std::pair<NodeBase*, std::string>> seen;
    std::vector<std::tuple<NodeBase*, size_t, std::string>> work{{block, i, vid}};
    while (!work.empty()) {
        auto [n, end, id] = std::move(work.back());
        work.pop_back();
        const auto* bb = dynamic_cast<BasicBlock*>(n);
        bool done = false;
        for (size_t k = bb ? std::min(end, bb->ins.size()) : 0; k-- > 0 && !done;) {
            if (GetLhsKey(bb->ins[k]) != id) continue;
            const auto rhs = bb->ins[k]->get_rhs();
            if (rhs.empty() || !rhs[0] || !rhs[0]->is_ident()) return false;
            done = dynamic_cast<ThisParam*>(rhs[0].get()) != nullptr;
            id = rhs[0]->Vid();
        }
        if (done) continue;
        const auto preds = graph.all_preds(n);
        if (n == graph.entry || preds.empty()) return false;
        for (NodeBase* p : preds)
            if (seen.emplace(p, id).second) work.emplace_back(p, SIZE_MAX, id);
    }
    return true;
}

static ConstructorCall FindConstructorCall(Graph& graph) {
    ConstructorCall call;
    for (NodeBase* n : graph.rpo) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        for (size_t i = 0; bb && i < bb->ins.size(); ++i) {
            const auto rhs = bb->ins[i] ? bb->ins[i]->get_rhs() : std::vector<IRFormPtr>{};
            const auto* inv =
                rhs.empty() ? nullptr : dynamic_cast<InvokeInstruction*>(rhs[0].get());
            if (call.block || !inv || inv->name() != "<init>") continue;
            const auto base = inv->var_map.find(inv->base());
            if (base == inv->var_map.end() ||
                (!dynamic_cast<ThisParam*>(base->second.get()) &&
                 !HoldsThis(graph, bb, i, base->first)))
                continue;
            call.block = bb;
            call.index = i;
        }
    }
    if (!call.block || graph.all_sucs(call.block).size() != graph.sucs(call.block).size())
        return {};
    auto reach = [&](std::vector<NodeBase*> work, std::unordered_set<NodeBase*>& seen) {
        while (!work.empty()) {
            NodeBase* n = work.back();
            work.pop_back();
            if (!seen.insert(n).second || n == call.block) continue;
            for (NodeBase* s : graph.all_sucs(n)) work.push_back(s);
        }
    };
    reach(graph.sucs(call.block), call.after);
    std::unordered_set<NodeBase*> before;
    reach({graph.entry}, before);
    if (call.after.count(call.block) ||
        std::any_of(before.begin(), before.end(), [&](NodeBase* n) {
            return n != call.block && call.after.count(n);
        }))
        return {};
    return call;
}

// Beyond-DAD: see dataflow.h.
void MaterializeParams(Graph& graph, std::unordered_map<int, IRFormPtr>& lvars,
                       std::vector<std::pair<int, std::string>> wide) {
    if (wide.empty()) return;
    std::sort(wide.begin(), wide.end());
    int fresh = 0;
    for (const auto& [reg, _] : lvars) fresh = std::max(fresh, reg + 1);
    const ConstructorCall call = FindConstructorCall(graph);
    BasicBlock* pre = nullptr;
    std::vector<IRFormPtr> after_call;
    for (const auto& [reg, type] : wide) {
        const IRFormPtr param = lvars[reg];
        const std::string vid = "v" + std::to_string(reg);
        auto local = std::make_shared<Variable>("v" + std::to_string(fresh));
        local->set_type(type);
        lvars[fresh++] = local;
        std::vector<IRFormPtr> first, rest;  // up to the call, and after it
        for (NodeBase* n : graph.rpo) {
            size_t i = 0;
            for (const auto& [_, ins] : LocWithIns(n)) {
                const bool after =
                    n == call.block ? i > call.index : call.after.count(n) != 0;
                ++i;
                if (ins) (after ? rest : first).push_back(ins);
            }
        }
        const bool delayed =
            call.block && std::none_of(first.begin(), first.end(), [&](const IRFormPtr& f) {
                return GetLhsKey(f) == vid;
            });
        if (!delayed) rest.insert(rest.end(), first.begin(), first.end());
        for (const IRFormPtr& ins : rest) {
            if (GetLhsKey(ins) == vid) ins->replace_lhs(local);
            const auto used = ins->get_used_vars();
            if (std::find(used.begin(), used.end(), vid) != used.end())
                ins->replace_var(vid, local);
        }
        if (!delayed && !pre) pre = PrependEntry(graph);
        (delayed ? after_call : pre->ins)
            .push_back(std::make_shared<AssignExpression>(local, param));
        local->set_type(type);
    }
    if (!after_call.empty())
        call.block->ins.insert(call.block->ins.begin() + call.index + 1,
                               after_call.begin(), after_call.end());
}

// Beyond-DAD: see dataflow.h.
bool MaterializeNarrowParams(
    Graph& graph, std::unordered_map<int, IRFormPtr>& lvars,
    const std::unordered_map<std::string, std::string>& declared_params) {
    if (!graph.entry) return false;
    std::unordered_map<std::string, std::vector<const IRForm*>> defs;
    for (NodeBase* n : graph.rpo)
        for (const auto& [_, ins] : LocWithIns(n)) {
            const auto id = ins ? ins->GetLhsId() : std::nullopt;
            if (!id) continue;
            const auto rhs = ins->get_rhs();
            const auto* mv = dynamic_cast<const MoveExpression*>(ins.get());
            const bool ref = rhs.empty() || (mv && mv->move_kind() == MoveKind::Object);
            defs[*id].push_back(ref ? nullptr : rhs[0].get());
        }
    auto is_int = [](const std::string& t) {
        return t == "I" || t == "Z" || t == "B" || t == "S" || t == "C";
    };
    // Does a value of type `t` hold every value of type `v`?
    auto holds = [](const std::string& t, const std::string& v) {
        return v == t || v == "Z" || t == "I" || (t == "S" && v == "B");
    };
    auto holds_const = [](const std::string& t, int64_t v) {
        if (t == "Z") return v == 0 || v == 1;
        if (t == "B") return v >= -128 && v <= 127;
        if (t == "S") return v >= -32768 && v <= 32767;
        return t == "I" || (v >= 0 && v <= 65535);
    };
    // Can every value `root` is given be a `t`? A copy is asked what it copies; one
    // that leads back here adds nothing.
    auto fits = [&](const std::string& root, const std::string& t) {
        bool ok = true;
        std::set<std::string> seen{root};
        std::vector<std::string> work{root};
        std::function<void(const IRForm*)> value = [&](const IRForm* f) {
            if (!f || !is_int(f->get_type())) {
                return;  // merged with something else, not widened
            } else if (auto* c = dynamic_cast<const Constant*>(f)) {
                if (!holds_const(t, c->get_int_value())) ok = false;
            } else if (f->is_ident()) {
                if (seen.insert(f->Vid()).second) work.push_back(f->Vid());
            } else if (auto* be = dynamic_cast<const BinaryExpression*>(f);
                       be && (be->op() == "&" || be->op() == "|" || be->op() == "^")) {
                for (const auto& arg : {be->arg1_id(), be->arg2_id()}) {
                    auto it = be->var_map.find(arg);
                    value(it == be->var_map.end() ? nullptr : it->second.get());
                }
            } else if (!holds(t, f->get_type())) {
                ok = false;
            }
        };
        while (!work.empty()) {
            const std::string id = work.back();
            work.pop_back();
            if (auto dp = declared_params.find(id); dp != declared_params.end())
                ok = ok && holds(t, dp->second);
            if (auto it = defs.find(id); it != defs.end())
                for (const IRForm* f : it->second) value(f);
        }
        return ok;
    };
    std::vector<std::pair<int, std::string>> wide;
    for (const auto& [reg, var] : lvars) {
        const std::string vid = "v" + std::to_string(reg);
        const auto dp = declared_params.find(vid);
        if (dp == declared_params.end() || dp->second == "I" ||
            !is_int(dp->second) || !defs.count(vid) ||
            !dynamic_cast<Param*>(var.get()))
            continue;
        if (!fits(vid, dp->second)) wide.emplace_back(reg, "I");
    }
    MaterializeParams(graph, lvars, wide);
    return !wide.empty();
}

// =============================================================================
// DummyNode — DAD dataflow.py:323
// =============================================================================
DummyNode::DummyNode(std::string n) : Node(std::move(n)) {}

// =============================================================================
// group_variables — DAD dataflow.py:337
// =============================================================================
VariableGroups GroupVariables(
    const std::unordered_map<int, IRFormPtr>& lvars,
    const ChainMap& du, const ChainMap& ud) {
    std::unordered_map<std::string, std::vector<int>> treated;
    VariableGroups variables;
    // Lookup: var_str → index in variables (for O(1) append-to-existing-group).
    std::unordered_map<std::string, size_t> var_idx;

    std::vector<VarLocKey> keys;
    keys.reserve(du.size());
    for (const auto& kv : du) keys.push_back(kv.first);
    std::sort(keys.begin(), keys.end(),
              [](const VarLocKey& a, const VarLocKey& b) {
                  if (a.var != b.var) return a.var < b.var;
                  return std::to_string(a.loc) < std::to_string(b.loc);
              });

    // VarLocKey.var arrives as "vN" (the IR's string register form, e.g.
    // from get_used_vars). `lvars` is int-keyed by register number — DAD
    // uses int register IDs throughout. Strip the leading 'v' before stoi
    // so the lookup succeeds; previously every check raised invalid_argument
    // and was silently swallowed, leaving `variables` empty and disabling
    // SplitVariables (root cause of the IR-cycle masking guards).
    auto in_lvars = [&](const std::string& s) -> bool {
        std::string_view sv{s};
        if (!sv.empty() && sv.front() == 'v') sv.remove_prefix(1);
        if (sv.empty()) return false;
        try {
            const int k = std::stoi(std::string{sv});
            return lvars.find(k) != lvars.end();
        } catch (...) {
            return false;
        }
    };

    for (const VarLocKey& k : keys) {
        const std::string& var = k.var;
        const int loc = k.loc;
        if (!in_lvars(var)) continue;
        auto& trv = treated[var];
        if (std::find(trv.begin(), trv.end(), loc) != trv.end()) continue;
        std::vector<int> defs = {loc};
        std::set<int> uses;
        auto duit = du.find(k);
        if (duit != du.end()) uses.insert(duit->second.begin(),
                                          duit->second.end());
        bool change = true;
        while (change) {
            change = false;
            for (int use : uses) {
                VarLocKey uk{var, use};
                auto udit = ud.find(uk);
                if (udit == ud.end()) continue;
                for (int ldef : udit->second) {
                    if (std::find(defs.begin(), defs.end(), ldef) ==
                        defs.end()) {
                        defs.push_back(ldef);
                        change = true;
                    }
                }
            }
            for (size_t di = 1; di < defs.size(); ++di) {
                VarLocKey dk{var, defs[di]};
                auto duit2 = du.find(dk);
                if (duit2 == du.end()) continue;
                std::set<int> luses(duit2->second.begin(),
                                    duit2->second.end());
                for (int use : luses) {
                    if (uses.insert(use).second) change = true;
                }
            }
        }
        trv.insert(trv.end(), defs.begin(), defs.end());
        auto vit = var_idx.find(var);
        if (vit == var_idx.end()) {
            var_idx[var] = variables.size();
            variables.emplace_back(var, GroupedVersions{});
            vit = var_idx.find(var);
        }
        variables[vit->second].second.emplace_back(
            defs, std::vector<int>(uses.begin(), uses.end()));
    }
    return variables;
}

// =============================================================================
// split_variables — DAD dataflow.py:368
// =============================================================================
// Beyond-DAD (jadx-informed, dupConst/splitByPhi concept — FixTypesVisitor):
// DAD's GroupVariables merges a register's ref-typed def(s) and prim-typed
// def(s) into ONE version when they reach a common use, so a register reused
// across a reference and a primitive (e.g. `FontCallback v = param` on one path,
// `v = -3` on another) is typed once and emits invalid Java. Where the two
// type-regions' USES are DISJOINT (no single use reached by BOTH a ref def and a
// prim def — i.e. no genuine merge/phi point), the version can be split back
// into a ref-version and a prim-version by pure renaming (the jadx SSA model
// keeps them separate to begin with; we re-separate after the fact). A version
// with a genuine phi-use (a use reached by both regions) is left unsplit (a
// later cut may insert a move, as jadx's tryInsertAdditionalMove does).
//
// Returns the sub-partitions of a conflated version if it splits cleanly, else
// an empty vector (caller keeps the original single version). Each partition is
// (defs, uses) like a GroupVariables version; the existing SplitVariables loop
// then types each from its own defs.
// `conflated` is set true when the version is a GENUINE ref+prim conflation (a
// real reference def AND a real primitive def, confirmed from the DIRECT def
// types — NOT the gt-based over-approximation) regardless of whether it splits
// cleanly. The caller: clean partitions → split; else if conflated → type the
// version `Object` (jadx Object+cast, for the phi-use case); else normal.
static std::vector<std::pair<std::vector<int>, std::vector<int>>>
SplitConflatedVersion(const std::string& var_str,
                      const std::vector<int>& defs,
                      const std::vector<int>& uses,
                      const ChainMap& ud, Graph& graph, bool& conflated) {
    auto is_ref = [](const std::string& t) {
        return !t.empty() && (t.front() == 'L' || t.front() == '[');
    };
    auto is_prim = [](const std::string& t) {
        return t.size() == 1 &&
               std::string("IJZBSCFD").find(t[0]) != std::string::npos;
    };
    // Region of a def, NARROW to the clearest genuine-invalid conflation signal:
    //   'R' a REFERENCE producer (a ref-typed def, incl. a move off a ref var —
    //       an object trivially widens to Object, never a false conflation),
    //   'P' a NONZERO INTEGER LITERAL constant (`= -3`) — a literal int in the
    //       SAME register as a reference is the irreconcilable conflation that
    //       renders `RefType v = -3`; a move / arithmetic / method-result prim
    //       is NOT counted (it may resolve, and typing such a register Object
    //       would degrade a clean primitive — the over-fire we must avoid),
    //   'N' the null constant (0 in a ref slot) — neutral,
    //   'U' anything else → bail (do not risk a wrong Object-typing).
    auto region_of = [&](int loc) -> char {
        if (loc < 0) return 'U';
        IRFormPtr in = graph.get_ins_from_loc(loc);
        if (!in) return 'U';
        auto rhs = in->get_rhs();
        if (rhs.empty() || !rhs[0]) return 'U';
        if (auto* c = dynamic_cast<Constant*>(rhs[0].get())) {
            if (is_ref(c->get_type())) return 'R';       // const-string / class
            if (c->get_int_value() == 0) return 'N';     // null / zero
            if (is_prim(c->get_type())) return 'P';      // nonzero int literal
            return 'U';
        }
        // A move (`v = vSrc`) is classified by vSrc's LIVE type — the SAME
        // move-source policy the split-time typing 30 lines below uses (it too
        // trusts a move source only when it is a reference). A stale/false ref
        // move-source could in principle mislabel a clean primitive 'R'
        // (adversarial-review, conf 45) — but this is the established, accepted
        // trust direction (an object only widens; the over-fire we actively
        // avoid is the reverse — a non-const PRIM move → 'U' bail below), and it
        // did NOT manifest as any invalid-Java increase on the corpus a/b
        // (25,309 classes, ref/Object=nonzero-int count unchanged). A non-ref
        // move / method-result / field is 'U' (bail) — never a false 'P'.
        const std::string t = rhs[0]->get_type();
        if (is_ref(t)) return 'R';                       // ref producer / move
        return 'U';                                      // non-const prim → bail
    };
    std::unordered_map<int, char> dreg;
    bool has_r = false, has_p = false;
    for (int d : defs) {
        char r = region_of(d);
        if (r == 'U') return {};                 // unclassifiable def → bail
        dreg[d] = r;
        if (r == 'R') has_r = true;
        if (r == 'P') has_p = true;
    }
    if (!has_r || !has_p) return {};             // not a ref+prim conflation
    conflated = true;                            // genuine ref+prim conflation
    // Partition each use by the regions of the defs that REACH it (ud). A use
    // reached by both an R def and a P def is a genuine phi — bail (no clean
    // rename). 'N' (null) defs are neutral and do not force a region.
    std::vector<int> uses_r, uses_p;
    for (int u : uses) {
        auto it = ud.find(VarLocKey{var_str, u});
        if (it == ud.end()) return {};           // no reaching info → bail
        bool ur = false, up = false;
        for (int d : it->second) {
            auto dit = dreg.find(d);
            if (dit == dreg.end()) continue;      // a def from another version
            if (dit->second == 'R') ur = true;
            else if (dit->second == 'P') up = true;
        }
        if (ur && up) return {};                  // genuine phi-use → bail
        if (ur) uses_r.push_back(u);
        else if (up) uses_p.push_back(u);
        else return {};                           // reached only by 'N' → ambiguous
    }
    // Split the defs by region ('N' null defs go with... the prim side, since a
    // `= 0` on a reference renders `= null` anyway and on a prim is a real 0;
    // but a genuine conflation here has no bare N — keep it simple: N with R).
    std::vector<int> defs_r, defs_p;
    for (int d : defs) {
        char r = dreg[d];
        if (r == 'R' || r == 'N') defs_r.push_back(d);
        else defs_p.push_back(d);
    }
    if (defs_r.empty() || defs_p.empty()) return {};
    return {{defs_r, uses_r}, {defs_p, uses_p}};
}

// Beyond-DAD (dexllm#132): a catch variable whose version also has a def that
// is not a move-exception is written outside its own clause (in the handler,
// or as a null merged with it). Two move-exceptions in one version are two
// clauses' parameters sharing a register, which needs no mark.
template <class Defs>
static void MarkReassignedCatch(Graph& graph, const Defs& defs) {
    std::vector<MoveExceptionExpression*> mes;
    bool other = false;
    for (int loc : defs) {
        IRFormPtr in = loc < 0 ? nullptr : graph.get_ins_from_loc(loc);
        if (auto* me = dynamic_cast<MoveExceptionExpression*>(in.get()))
            mes.push_back(me);
        else
            other = true;
    }
    if (other)
        for (auto* me : mes) me->reassigned = true;
}

// Beyond-DAD: see dataflow.h.
void TypeParamsAndCopies(
    Graph& graph, const std::unordered_map<int, IRFormPtr>& lvars,
    const std::unordered_map<std::string, std::string>& declared_params) {
    for (const auto& [_, f] : lvars)
        if (auto* self = dynamic_cast<ThisParam*>(f.get()))
            self->set_type(self->cls);
        else if (auto dp = declared_params.find(f->Vid());
                 dynamic_cast<Param*>(f.get()) && dp != declared_params.end())
            f->set_type(dp->second);
    std::unordered_map<std::string, Variable*> vars;
    for (const auto& [_, f] : lvars)
        if (auto* v = dynamic_cast<Variable*>(f.get());
            v && !dynamic_cast<Param*>(v))
            vars[v->Vid()] = v;
    std::vector<std::pair<Variable*, const MoveExpression*>> copies;
    // written by something other than such a copy or a constant
    std::set<std::string> written;
    std::unordered_map<std::string, std::vector<const IRForm*>> values;
    for (NodeBase* n : graph.rpo)
        for (const auto& [_, ins] : LocWithIns(n)) {
            const auto id = ins ? ins->GetLhsId() : std::nullopt;
            if (!id) continue;
            const auto rhs = ins->get_rhs();
            const IRForm* value = rhs.empty() ? nullptr : rhs[0].get();
            values[*id].push_back(value);
            const auto* mv = dynamic_cast<const MoveExpression*>(ins.get());
            const auto* c = dynamic_cast<const Constant*>(value);
            if (mv && !dynamic_cast<const MoveResultExpression*>(mv) &&
                (mv->move_kind() == MoveKind::Plain || mv->move_kind() == MoveKind::Wide)) {
                if (auto it = vars.find(*id); it != vars.end())
                    copies.emplace_back(it->second, mv);
            } else if (!c || c->get_type().size() != 1) {
                written.insert(*id);
            }
        }
    auto fits = [](const MoveExpression* mv, const std::string& t) {
        return t.size() == 1 && (t == "J" || t == "D") == (mv->move_kind() == MoveKind::Wide);
    };
    // What something other than 0, 1 and booleans reaches, a copy at a time.
    std::unordered_set<std::string> numbers;
    {
        std::unordered_map<std::string, std::vector<std::string>> copied_to;
        std::vector<std::string> todo;
        for (const auto& [vid, vs] : values)
            for (const IRForm* v : vs) {
                bool number;
                if (const auto* c = dynamic_cast<const Constant*>(v)) {
                    number = c->get_int_value() != 0 && c->get_int_value() != 1;
                } else {
                    const bool copy = v && v->is_ident() && values.count(v->Vid());
                    if (copy) copied_to[v->Vid()].push_back(vid);
                    number = !v || (v->get_type() != "Z" &&
                                    (!copy || dynamic_cast<const Param*>(v)));
                }
                if (number && numbers.insert(vid).second) todo.push_back(vid);
            }
        while (!todo.empty()) {
            const std::string vid = std::move(todo.back());
            todo.pop_back();
            for (const auto& dst : copied_to[vid])
                if (numbers.insert(dst).second) todo.push_back(dst);
        }
    }
    std::set<std::string> retyped;
    for (const auto& [dst, mv] : copies) {
        const std::string vid = dst->Vid();
        if (retyped.count(vid)) continue;
        const std::string t = mv->get_rhs()[0]->get_type();
        const std::string& old = dst->get_type();
        if (!fits(mv, t)) continue;
        // A number in a `boolean`: any `boolean` it also holds is `b ? 1 : 0`.
        const bool number = old == "Z" && t != "Z" && fits(mv, old) && numbers.count(vid);
        if (!number && fits(mv, old)) {
            // an `int` copied into the `byte` the register held elsewhere;
            // InferCascadeTypes narrows it again where every source allows it
            const bool narrow = t == "I" && (old == "B" || old == "S" || old == "C");
            if (!narrow || written.count(vid)) continue;
        } else if (!number && written.count(vid) && old.size() != 1) {
            continue;  // a reference on another path
        }
        dst->set_type(number ? "I" : t);
        retyped.insert(vid);
    }
    // What it copies may be mistyped too: a constant in a register an object used.
    for (const auto& [dst, mv] : copies)
        if (dst->get_type().size() != 1 && !written.count(dst->Vid()))
            dst->set_type(mv->move_kind() == MoveKind::Wide ? "J" : "I");
}

void SplitVariables(Graph& graph,
                    std::unordered_map<int, IRFormPtr>& lvars,
                    ChainMap& du, ChainMap& ud) {
    auto variables = GroupVariables(lvars, du, ud);
    int nb_vars = 0;
    for (const auto& [k, _] : lvars) nb_vars = std::max(nb_vars, k + 1);

    // Beyond-DAD (jadx-informed): a genuine ref+prim conflation — a register
    // reused across a reference and a primitive, merged by GroupVariables into
    // one version. Where the two regions' USES are disjoint, split cleanly
    // (rename). Where they merge at a phi-use (no clean split), type the version
    // `Object` — the honest common type; the Writer then emits an explicit cast
    // at each type-specific use so the consuming LLM sees the real type there
    // (see writer.cpp visit_invoke). An unsplit conflation is a single version
    // the rename loop skips, so it is Object-typed inline here.
    for (auto& [var_str, versions] : variables) {
        std::vector<std::pair<std::vector<int>, std::vector<int>>> expanded;
        bool changed = false, any_conflated_unsplit = false;
        for (auto& [defs, uses] : versions) {
            bool conflated = false;
            auto parts =
                SplitConflatedVersion(var_str, defs, uses, ud, graph, conflated);
            if (parts.empty()) {
                expanded.emplace_back(defs, uses);
                if (conflated) any_conflated_unsplit = true;
            } else {
                for (auto& p : parts) expanded.push_back(std::move(p));
                changed = true;
            }
        }
        if (changed) versions.swap(expanded);
        // Only a still-single (unsplit) conflated register is Object-typed here;
        // a register that also split otherwise is handled per-version below.
        if (any_conflated_unsplit && versions.size() == 1) {
            std::string_view sv{var_str};
            if (!sv.empty() && sv.front() == 'v') sv.remove_prefix(1);
            try {
                int vi = std::stoi(std::string{sv});
                auto it = lvars.find(vi);
                // Exclude a PARAM: its declared type comes from the method proto
                // (the signature is emitted from that, not the Variable), so
                // Object-typing it would only make the body uses render `(Type)
                // p` casts that disagree with the unchanged signature — redundant
                // noise, not a genuine conflation fix.
                if (it != lvars.end() && it->second &&
                    !dynamic_cast<Param*>(it->second.get()) &&
                    !dynamic_cast<ThisParam*>(it->second.get()))
                    it->second->set_type("Ljava/lang/Object;");
            } catch (...) {}
        }
    }

    // Beyond-DAD: a parameter whose incoming value is never read, and whose
    // register the body then uses for something else. That one version is a new
    // variable, not the parameter: writing to `p1` gives it the parameter's type.
    std::unordered_map<std::string, IRFormPtr> registers;
    for (const auto& [_, v] : lvars)
        if (v) registers.emplace(v->Vid(), v);
    auto reused = [&](const std::string& vid, const std::vector<int>& defs) {
        const auto it = registers.find(vid);
        return it != registers.end() && dynamic_cast<Param*>(it->second.get()) &&
               std::none_of(defs.begin(), defs.end(), [](int d) { return d < 0; });
    };

    // Beyond-DAD (dexllm#104): how often each register is written. One the
    // version does not account for is a write nothing reads, and DAD leaves the
    // register the type of its LAST write (`String v0 = 200`).
    std::unordered_map<std::string, size_t> writes;
    for (NodeBase* n : graph.rpo)
        for (const auto& [_, ins] : LocWithIns(n))
            if (const auto id = ins ? ins->GetLhsId() : std::nullopt) ++writes[*id];

    // Beyond-DAD: the type a version's OWN definitions give it, not the one the
    // register was last written with. DAD copies orig_var.type to every version
    // (dataflow.py:382), so when a register is reused across types -- e.g.
    // `const v0,#1` then `new-instance v0, LFoo;` then `iget v0,...:I` -- the
    // object version inherits the last `int`, emitting invalid Java
    // `int v0_x = new Foo()`. We read the defining instruction's rhs type
    // instead (the value actually assigned). On multi-def disagreement prefer a
    // reference/array type over a primitive (the bug direction). Empty/absent
    // rhs -> "", and the version keeps the register's type.
    // A `vDst = move vSrc` def is only PARTLY trusted: its rhs is the live,
    // SHARED source Variable, whose get_type() reflects vSrc's LAST mutation --
    // if vSrc is reused across types after the move the read is stale. The
    // dangerous direction is a stale PRIMITIVE making an object version look
    // primitive (the very bug we fix), so from a move source (is_ident rhs) we
    // trust only a REFERENCE/array type of a `move-object` (which can only make
    // the version more object-like, never wrongly primitive). An
    // intrinsically-typed rhs (new-instance / const / field / invoke / cast --
    // non-ident) is always trusted. dexllm#94: a `move-result` rhs is ident but is NOT a move source
    // -- it is the invoke's own result temporary (Variable::invoke_result),
    // created and written once by that invoke, so its type is the call's
    // declared return type and cannot be stale. Trusting it only for a reference
    // left a primitive result to the register's last write: `Math.min(II)I`
    // into a register later reused for an `aget-float` rendered
    // `float v0_3 = Math.min(...)`, then `a[v0_3]`.
    auto type_of_defs = [&](const std::string& vid, const std::vector<int>& defs,
                            const std::vector<int>& uses) {
        std::string def_type;
        bool bits = false;  // def_type is a constant's, which the opcode leaves open
        auto is_ref = [](const std::string& t) {
            return !t.empty() && (t.front() == 'L' || t.front() == '[');
        };
        for (int loc : defs) {
            IRFormPtr ins = loc < 0 ? nullptr : graph.get_ins_from_loc(loc);
            if (!ins) continue;
            auto rhs = ins->get_rhs();
            // Beyond-DAD (dexllm#130): a `move-exception` def has no rhs. Its
            // type is the handler's exception type. JoinReferenceTypes joins
            // it with the version's other defs.
            if (const auto* me = dynamic_cast<const MoveExceptionExpression*>(ins.get())) {
                if (!is_ref(def_type) && is_ref(me->get_type())) def_type = me->get_type();
                continue;
            }
            if (rhs.empty() || !rhs[0]) continue;
            std::string t = rhs[0]->get_type();
            const auto* rv = dynamic_cast<Variable*>(rhs[0].get());
            const bool invoke_result = rv && rv->invoke_result;
            // The opcode of a copy says whether a reference moves.
            const auto* mv = dynamic_cast<const MoveExpression*>(ins.get());
            const bool primitive = mv && (mv->move_kind() == MoveKind::Plain ||
                                          mv->move_kind() == MoveKind::Wide);
            const bool trust = !t.empty() && (!rhs[0]->is_ident() || invoke_result ||
                                              (is_ref(t) && !primitive));
            const bool constant = dynamic_cast<Constant*>(rhs[0].get());
            const bool names_the_bits =
                bits && !constant &&
                ((def_type == "J" && t == "D") || (def_type == "I" && t == "F"));
            if (trust && (def_type.empty() || (is_ref(t) && !is_ref(def_type)) ||
                          names_the_bits)) {
                def_type = std::move(t);
                bits = constant;
            }
        }
        if (def_type.empty()) return def_type;
        // A version that is itself a genuine ref+nonzero-int conflation (a real
        // reference def AND a real int-literal def merging at a phi) has no
        // single Java type -- the ref-preference above would type it a reference
        // and render the misleading `zzj v = 1` -- so it is `Object` (the Writer
        // then casts its ref uses). Only the flag is used: it is decided from
        // the DIRECT def rhs types, which renaming a version does not touch.
        bool conflated = false;
        SplitConflatedVersion(vid, defs, uses, ud, graph, conflated);
        return conflated ? std::string("Ljava/lang/Object;") : def_type;
    };

    // Such a write is of no version, so when it gave the register another type
    // the version is a variable of its own.
    auto dead_write = [&](const std::string& vid, const std::vector<int>& defs,
                          const std::vector<int>& uses) {
        const auto it = writes.find(vid);
        if (it == writes.end() || it->second <= defs.size() ||
            std::any_of(defs.begin(), defs.end(), [](int d) { return d < 0; }))
            return false;
        const auto var = registers.find(vid);
        if (var == registers.end()) return false;
        const std::string own = type_of_defs(vid, defs, uses);
        return !own.empty() && own != var->second->get_type();
    };

    auto kind = [](const std::string& t) {
        if (t.size() > 1) return 'L';
        return t == "J" || t == "F" || t == "D" ? t.front() : 'I';
    };
    for (auto& [var_str, versions] : variables) {
        if (versions.size() == 1 && !reused(var_str, versions[0].first) &&
            !dead_write(var_str, versions[0].first, versions[0].second)) {
            MarkReassignedCatch(graph, versions[0].first);
            // The last write may be a copy, with the type its source had then.
            const std::string own =
                type_of_defs(var_str, versions[0].first, versions[0].second);
            const auto reg = registers.find(var_str);
            if (reg != registers.end() && own.size() == 1 &&
                !dynamic_cast<Param*>(reg->second.get())) {
                const char was = kind(reg->second->get_type());
                if (was != kind(own) &&
                    (was == 'L' ||
                     // InferCascadeTypes proves a float or a double
                     kind(own) == 'I' || own == "J"))
                    reg->second->set_type(own);
            }
            continue;
        }
        // var_str is "vN" — strip leading 'v' for the int-keyed lvars lookup
        // (same fix as in_lvars in GroupVariables above).
        std::string_view sv{var_str};
        if (!sv.empty() && sv.front() == 'v') sv.remove_prefix(1);
        if (sv.empty()) continue;
        int var_int = 0;
        try { var_int = std::stoi(std::string{sv}); } catch (...) { continue; }
        auto orig_it = lvars.find(var_int);
        if (orig_it == lvars.end()) continue;
        IRFormPtr orig_var = orig_it->second;
        lvars.erase(orig_it);
        std::string orig_type = orig_var ? orig_var->get_type() : std::string{};

        for (size_t i = 0; i < versions.size(); ++i) {
            const auto& [defs_vec, uses_vec] = versions[i];
            const int dmin = *std::min_element(defs_vec.begin(),
                                               defs_vec.end());
            MarkReassignedCatch(graph, defs_vec);
            // A parameter keeps its declared type.
            const std::string own_type =
                dmin < 0 ? std::string{} : type_of_defs(var_str, defs_vec, uses_vec);
            IRFormPtr new_version;
            if (dmin < 0) {
                auto* tp = dynamic_cast<ThisParam*>(orig_var.get());
                if (tp) {
                    new_version =
                        std::make_shared<ThisParam>(var_str, tp->cls);
                } else {
                    new_version =
                        std::make_shared<Param>(var_str, orig_type);
                }
                lvars[var_int] = new_version;
            } else {
                // Match the "vN" convention used everywhere else in vmap/dvars.
                // Previously we used bare std::to_string(nb_vars), making the
                // new split variable's Vid() "5" while dvars keys are "v5" —
                // PlaceDeclarations then never found the var and skipped its
                // declaration, leaving inline `int v5 = 0;` in branch scope.
                new_version = std::make_shared<Variable>(
                    "v" + std::to_string(nb_vars));
                new_version->set_type(orig_type);
                lvars[nb_vars] = new_version;
                ++nb_vars;
            }
            if (auto* v = dynamic_cast<Variable*>(new_version.get())) {
                v->name = var_str + "_" + std::to_string(i);
            }
            const std::string nv = new_version->Vid();
            for (int loc : defs_vec) {
                if (loc < 0) continue;
                IRFormPtr ins = graph.get_ins_from_loc(loc);
                if (!ins) continue;
                ins->replace_lhs(new_version);
                VarLocKey old_k{var_str, loc};
                auto it = du.find(old_k);
                if (it != du.end()) {
                    auto val = std::move(it->second);
                    du.erase(it);
                    du[VarLocKey{nv, loc}] = std::move(val);
                }
            }
            if (dmin >= 0 && !own_type.empty()) new_version->set_type(own_type);
            for (int loc : uses_vec) {
                IRFormPtr ins = graph.get_ins_from_loc(loc);
                if (!ins) continue;
                ins->replace_var(var_str, new_version);
                VarLocKey old_k{var_str, loc};
                auto it = ud.find(old_k);
                if (it != ud.end()) {
                    auto val = std::move(it->second);
                    ud.erase(it);
                    ud[VarLocKey{nv, loc}] = std::move(val);
                }
            }
        }
    }
    // A value nothing reads is of no version. One a handler still needs is written
    // out, and the register's last type need not be its own. An exception shares
    // its variable with other exceptions, and with nothing else.
    std::unordered_set<std::string> holds;   // written with more than exceptions
    std::unordered_set<std::string> copied;  // read after a copy of a primitive
    for (NodeBase* n : graph.rpo)
        for (const auto& [loc, ins] : LocWithIns(n)) {
            const auto id = ins ? ins->GetLhsId() : std::nullopt;
            if (!id || dynamic_cast<MoveExceptionExpression*>(ins.get())) continue;
            holds.insert(*id);
            const auto* mv = dynamic_cast<const MoveExpression*>(ins.get());
            if (mv && du.count(VarLocKey{*id, loc}) &&
                (mv->move_kind() == MoveKind::Plain || mv->move_kind() == MoveKind::Wide))
                copied.insert(*id);
        }
    for (NodeBase* n : graph.rpo)
        for (const auto& [loc, ins] : LocWithIns(n)) {
            const auto id = ins ? ins->GetLhsId() : std::nullopt;
            if (!id || du.count(VarLocKey{*id, loc})) continue;
            const auto rhs = ins->get_rhs();
            const auto at = ins->var_map.find(*id);
            auto* old = at == ins->var_map.end() ? nullptr
                                                 : dynamic_cast<Variable*>(at->second.get());
            const bool caught = dynamic_cast<MoveExceptionExpression*>(ins.get());
            if (!old || (!caught && (rhs.empty() || !rhs[0] || rhs[0]->is_ident())))
                continue;
            if (caught && !holds.count(*id) && !dynamic_cast<Param*>(old)) continue;
            const std::string own = caught ? ins->get_type() : rhs[0]->get_type();
            // A parameter's type here is the register's last one, not the declared.
            if (own.empty() || (own == old->get_type() && !dynamic_cast<Param*>(old) &&
                                (own.size() == 1 || !copied.count(*id))))
                continue;
            auto dead = std::make_shared<Variable>("v" + std::to_string(nb_vars));
            dead->set_type(own);
            dead->name = old->name + "_" + std::to_string(nb_vars);
            lvars[nb_vars++] = dead;
            ins->replace_lhs(dead);
        }
}

// =============================================================================
// ReachDefResult — DAD dataflow.py:406 reach_def_analysis
// =============================================================================
ReachDefResult::ReachDefResult(Graph& graph,
                               const std::vector<std::string>& params) {
    NodeBase* old_entry = graph.entry;
    NodeBase* old_exit = graph.exit;
    dummy_entry_ = std::make_unique<DummyNode>("entry");
    graph.add_node(dummy_entry_.get());
    if (old_entry) graph.add_edge(dummy_entry_.get(), old_entry);
    graph.entry = dummy_entry_.get();
    if (old_exit) {
        dummy_exit_ = std::make_unique<DummyNode>("exit");
        graph.add_node(dummy_exit_.get());
        graph.add_edge(old_exit, dummy_exit_.get());
        graph.rpo.push_back(dummy_exit_.get());
    }

    analysis_ = std::make_unique<BasicReachDef>(graph, params);
    analysis_->run();

    graph.remove_node(dummy_entry_.get());
    if (dummy_exit_) graph.remove_node(dummy_exit_.get());
    graph.entry = old_entry;
}

// =============================================================================
// build_def_use — DAD dataflow.py:432
// =============================================================================
DefUseChains BuildDefUse(Graph& graph,
                         const std::vector<std::string>& lparams) {
    ReachDefResult result(graph, lparams);
    BasicReachDef& analysis = result.analysis();

    DefUseChains chains;
    for (NodeBase* node : graph.rpo) {
        for (const auto& [i, ins] : LocWithIns(node)) {
            if (!ins) continue;
            for (const auto& var : ins->get_used_vars()) {
                if (analysis.def_to_loc.find(var) ==
                    analysis.def_to_loc.end()) {
                    continue;
                }
                auto& ldefs = analysis.defs[node];
                int prior_def = -1;
                auto lit = ldefs.find(var);
                if (lit != ldefs.end()) {
                    for (int v : lit->second) {
                        if (prior_def < v && v < i) prior_def = v;
                    }
                }
                if (prior_def >= 0) {
                    chains.ud[VarLocKey{var, i}].push_back(prior_def);
                } else {
                    const auto& dlocs = analysis.def_to_loc[var];
                    const auto& rset = analysis.R[node];
                    auto& target = chains.ud[VarLocKey{var, i}];
                    for (int v : dlocs) {
                        if (rset.find(v) != rset.end()) target.push_back(v);
                    }
                }
            }
        }
    }
    for (const auto& [k, defs_loc] : chains.ud) {
        for (int def_loc : defs_loc) {
            chains.du[VarLocKey{k.var, def_loc}].push_back(k.loc);
        }
    }
    return chains;
}

// =============================================================================
// place_declarations — DAD dataflow.py:471
// =============================================================================
void PlaceDeclarations(
    Graph& graph,
    const std::unordered_map<std::string, IRFormPtr>& dvars,
    const ChainMap& /*du*/, const ChainMap& ud) {
    auto idom = graph.immediate_dominators();
    for (NodeBase* node : graph.post_order()) {
        for (const auto& [loc, ins] : LocWithIns(node)) {
            if (!ins) continue;
            auto used = ins->get_used_vars();
            for (const auto& var : used) {
                auto dit = dvars.find(var);
                if (dit == dvars.end()) continue;
                auto* v = dynamic_cast<Variable*>(dit->second.get());
                if (!v) continue;
                if (dynamic_cast<Param*>(dit->second.get())) continue;

                auto udit = ud.find(VarLocKey{var, loc});
                if (udit == ud.end()) continue;
                const auto& var_defs_locs = udit->second;
                std::unordered_set<NodeBase*> def_nodes;
                for (int def_loc : var_defs_locs) {
                    NodeBase* dn = graph.get_node_from_loc(def_loc);
                    if (!dn || dn->in_catch) continue;
                    // Skip unreachable nodes — they aren't in the idom map
                    // and have num=0, which would make CommonDom spin (DAD
                    // never sees these because post_order() yields only
                    // reachable nodes; our get_node_from_loc returns any
                    // node holding the loc, reachable or not).
                    if (idom.find(dn) == idom.end() && dn != graph.entry) continue;
                    def_nodes.insert(dn);
                }
                if (def_nodes.empty()) continue;
                auto dn_it = def_nodes.begin();
                NodeBase* common_dominator = *dn_it;
                def_nodes.erase(dn_it);
                for (NodeBase* dn : def_nodes) {
                    common_dominator =
                        CommonDom(idom, common_dominator, dn);
                }
                auto* cd_bb = dynamic_cast<BasicBlock*>(common_dominator);
                if (!cd_bb || !cd_bb->has_ins_range) continue;
                // DAD dataflow.py:495-499 — skip declaration when ANY def loc
                // is inside the common dominator's instruction range (the
                // def itself doubles as the declaration).
                bool any_in_range = false;
                for (int v_loc : var_defs_locs) {
                    if (v_loc >= cd_bb->ins_range_lo &&
                        v_loc < cd_bb->ins_range_hi) {
                        any_in_range = true;
                        break;
                    }
                }
                if (any_in_range) continue;
                cd_bb->add_variable_declaration(dit->second);
            }
        }
    }
}


// Does any path from `ins[from..]` of `start` read `reg` before writing it?
// Follows normal and exception edges; a block reached a second time adds
// nothing. Used by HoistUninitializedCopies (dexllm#121) to drop a copy no one
// reads -- a dead definition keeps the register from being split by version.
static bool RegReadLater(Graph& graph, BasicBlock* start, size_t from,
                         const std::string& reg) {
    std::vector<std::pair<NodeBase*, size_t>> work{{start, from}};
    std::set<NodeBase*> seen;
    while (!work.empty()) {
        auto [node, pos] = work.back();
        work.pop_back();
        auto* bb = dynamic_cast<BasicBlock*>(node);
        bool killed = false;
        if (bb) {
            const auto& ins = bb->get_ins();
            for (size_t k = pos; k < ins.size(); ++k) {
                auto used = ins[k]->get_used_vars();
                if (std::find(used.begin(), used.end(), reg) != used.end())
                    return true;
                auto lhs = ins[k]->GetLhsId();
                if (lhs && *lhs == reg) { killed = true; break; }
            }
        }
        if (killed) continue;
        for (NodeBase* s : graph.all_sucs(node))
            if (seen.insert(s).second) work.push_back({s, 0});
    }
    return false;
}

// Beyond-DAD (dexllm#121) — see the declaration in dataflow.h.
bool HoistUninitializedCopies(Graph& graph) {
    bool changed = false;
    for (NodeBase* node : graph.nodes) {
        auto* bb = dynamic_cast<BasicBlock*>(node);
        if (!bb) continue;
        auto& ins = bb->get_ins();
        for (size_t i = 0; i < ins.size(); ++i) {
            auto* alloc = dynamic_cast<AssignExpression*>(ins[i].get());
            if (!alloc || !alloc->lhs() ||
                !dynamic_cast<NewInstance*>(alloc->rhs().get()))
                continue;
            // Every register holding the uninitialized object, in the order it
            // acquired it: the allocation's own, then each copy's destination.
            std::vector<std::string> aliases{*alloc->lhs()};
            auto is_alias = [&](const std::string& v) {
                return std::find(aliases.begin(), aliases.end(), v) !=
                       aliases.end();
            };
            std::vector<size_t> copies;  // positions of `vD = <alias>`
            size_t init_at = 0;
            for (size_t k = i + 1; k < ins.size(); ++k) {
                IRForm* cur = ins[k].get();
                auto lhs = cur->GetLhsId();
                auto used = cur->get_used_vars();
                auto* mv = dynamic_cast<MoveExpression*>(cur);
                if (mv && mv->move_kind() == MoveKind::Object && lhs &&
                    !is_alias(*lhs) && used.size() == 1 && is_alias(used[0])) {
                    copies.push_back(k);
                    aliases.push_back(*lhs);
                    continue;
                }
                auto* as = dynamic_cast<AssignExpression*>(cur);
                auto* inv = as ? dynamic_cast<InvokeInstruction*>(as->rhs().get())
                               : nullptr;
                if (inv && inv->name() == "<init>" && is_alias(inv->base()) &&
                    lhs && *lhs == inv->base()) {
                    // An alias may be the receiver only, never an argument.
                    const auto& args = inv->args();
                    if (std::none_of(args.begin(), args.end(), is_alias))
                        init_at = k;
                    break;
                }
                const bool touches = (lhs && is_alias(*lhs)) ||
                                     std::any_of(used.begin(), used.end(), is_alias);
                if (touches) break;  // give up on this allocation
            }
            if (!init_at || copies.empty()) continue;

            auto* init = static_cast<AssignExpression*>(ins[init_at].get());
            auto* ctor = static_cast<InvokeInstruction*>(init->rhs().get());
            const std::string a0 = aliases.front();  // the allocation's register
            const IRFormPtr a0_var = alloc->var_map.at(a0);
            const std::string recv = *init->lhs();
            // The <init> runs on the ALLOCATION's register, whichever alias the
            // bytecode named: d8's /range form names a copy in the first
            // register of the window, a scratch register that holds other
            // values elsewhere in the method, so making it the object's home
            // would hand every later reader the scratch register's type.
            if (recv != a0) {
                ctor->replace_var(recv, a0_var);
                init->replace_lhs(a0_var);
            }
            // The rebuilt run: everything that is not a copy, in order (the
            // allocation stays where it was); the <init>; then one `vX = vA` per
            // other alias, in the order the aliases arose.
            std::vector<IRFormPtr> rebuilt;
            std::set<size_t> cset(copies.begin(), copies.end());
            for (size_t k = i; k <= init_at; ++k)
                if (!cset.count(k)) rebuilt.push_back(ins[k]);
            for (size_t k : copies) {
                const std::string x = *ins[k]->GetLhsId();
                const IRFormPtr x_var = ins[k]->var_map.at(x);
                // The receiver's copy was READ by the <init> it fed; re-made
                // after it, nothing may read it, and a dead definition would
                // leave the register unsplit, so its other versions inherit the
                // object's type (d8's /range receiver is a scratch register).
                // Keep it only if some path reads the register first.
                if (x == recv && x != a0 &&
                    !RegReadLater(graph, bb, init_at + 1, x)) {
                    rebuilt.push_back(nullptr);  // placeholder, removed below
                    continue;
                }
                // MoveExpression's ctor applies DAD's last-write rule
                // (lhs.set_type(rhs.get_type())); Construct already ran every
                // write of this register in order, so a write made now would
                // be the LAST and would win -- keep the type Construct left.
                const std::string kept = x_var->get_type();
                auto mv = std::make_shared<MoveExpression>(x_var, a0_var);
                x_var->set_type(kept);
                mv->set_move_kind(MoveKind::Object);
                mv->source_byte_off = ins[k]->source_byte_off;
                rebuilt.push_back(mv);
            }
            const size_t dropped = static_cast<size_t>(
                std::count(rebuilt.begin(), rebuilt.end(), nullptr));
            rebuilt.erase(std::remove(rebuilt.begin(), rebuilt.end(), nullptr),
                          rebuilt.end());
            std::copy(rebuilt.begin(), rebuilt.end(), ins.begin() + i);
            ins.erase(ins.begin() + i + rebuilt.size(),
                      ins.begin() + i + rebuilt.size() + dropped);
            changed = true;
        }
    }
    return changed;
}


// Beyond-DAD (dexllm#122) — the per-method facts ScopeEscapingDefs needs,
// gathered once: walking loc_to_ins again for every try made a method of many
// tries quadratic.
struct ScopeIndex {
    std::unordered_map<const IRForm*, int> loc_of;
    // every loc that defines or reads a variable id, ascending
    std::unordered_map<std::string, std::vector<int>> touches;
    std::unordered_map<std::string, int> first_def;
    std::unordered_map<int, const IRForm*> at;
    std::unordered_set<std::string> catch_vars;  // move-exception defs
};

std::shared_ptr<const ScopeIndex> BuildScopeIndex(const Graph& graph) {
    auto ix = std::make_shared<ScopeIndex>();
    std::vector<int> locs;
    for (const auto& [loc, ins] : graph.loc_to_ins)
        if (ins) locs.push_back(loc);
    std::sort(locs.begin(), locs.end());
    for (int loc : locs) {
        const IRFormPtr& ins = graph.loc_to_ins.at(loc);
        ix->loc_of.emplace(ins.get(), loc);
        ix->at.emplace(loc, ins.get());
        std::set<std::string> ids;
        for (const auto& u : ins->get_used_vars()) ids.insert(u);
        if (auto lhs = ins->GetLhsId()) {
            ids.insert(*lhs);
            ix->first_def.emplace(*lhs, loc);
            if (dynamic_cast<const MoveExceptionExpression*>(ins.get()))
                ix->catch_vars.insert(*lhs);
        }
        for (const auto& id : ids) ix->touches[id].push_back(loc);
    }
    return ix;
}

// Beyond-DAD (dexllm#122) — see the declaration in dataflow.h.
std::vector<Variable*> ScopeEscapingDefs(
        const Graph& graph, const ScopeIndex& ix,
        const std::vector<NodeBase*>& bodies,
        const std::function<bool(NodeBase*)>& stop) {
    (void)graph;
    std::map<std::pair<int, std::string>, Variable*> hoist;
    std::unordered_set<Variable*> taken;
    auto take = [&](Variable* v, int at) {
        if (!v || v->declared || dynamic_cast<Param*>(v) ||
            ix.catch_vars.count(v->Vid()) || !taken.insert(v).second)
            return;
        hoist.emplace(std::make_pair(at, v->Vid()), v);
    };
    for (NodeBase* body : bodies) {
        if (!body) continue;
        std::unordered_set<int> region;           // locs written inside
        std::vector<int> region_locs;
        std::vector<Variable*> region_decls;      // var_to_declare inside
        std::vector<NodeBase*> work{body};
        std::unordered_set<NodeBase*> seen{body};
        auto push = [&](NodeBase* n) {
            if (n && !stop(n) && seen.insert(n).second) work.push_back(n);
        };
        while (!work.empty()) {
            NodeBase* n = work.back();
            work.pop_back();
            if (auto* bb = dynamic_cast<BasicBlock*>(n)) {
                for (const auto& ins : bb->get_ins()) {
                    if (!ins) continue;
                    auto l = ix.loc_of.find(ins.get());
                    if (l != ix.loc_of.end() && region.insert(l->second).second)
                        region_locs.push_back(l->second);
                }
                for (const auto& d : bb->var_to_declare)
                    if (auto* v = dynamic_cast<Variable*>(d.get()))
                        region_decls.push_back(v);
            }
            if (auto* lb = dynamic_cast<LoopBlock*>(n)) push(lb->cond_node);
            if (auto* tb = dynamic_cast<TryBlock*>(n)) {
                push(tb->try_start);
                for (NodeBase* c : tb->catch_nodes) push(c);
            }
            if (auto* cb = dynamic_cast<CatchBlock*>(n)) push(cb->catch_start);
            for (NodeBase* s2 : graph.sucs(n)) push(s2);
        }
        auto escapes = [&](const std::string& id, int* first_out) {
            auto t = ix.touches.find(id);
            if (t == ix.touches.end()) return false;
            for (int loc : t->second)
                if (!region.count(loc)) {
                    if (first_out) *first_out = loc;
                    return true;
                }
            return false;
        };
        std::sort(region_locs.begin(), region_locs.end());
        for (int loc : region_locs) {
            const IRForm* ins = ix.at.at(loc);
            auto lhs = ins->GetLhsId();
            if (!lhs || !escapes(*lhs, nullptr)) continue;
            auto it = ins->var_map.find(*lhs);
            take(it == ins->var_map.end()
                     ? nullptr : dynamic_cast<Variable*>(it->second.get()),
                 loc);
        }
        // A declaration PlaceDeclarations put on a node inside the region, for
        // a variable the region does not own: it would be written inside the
        // braces and leave every outside def and use undeclared.
        for (Variable* v : region_decls) {
            int out = INT32_MAX;
            if (!escapes(v->Vid(), &out)) continue;
            auto fd = ix.first_def.find(v->Vid());
            take(v, fd == ix.first_def.end() ? out : std::min(out, fd->second));
        }
    }
    std::vector<Variable*> out;
    for (auto& [key, v] : hoist) out.push_back(v);
    return out;
}

// Beyond-DAD (dexllm#101) — see dataflow.h.
void TypeBitwiseNodes(Graph& graph) {
    // operands before the node that holds them, over an explicit stack: an
    // expression tree is as deep as the input makes it
    std::unordered_set<IRForm*> seen;
    std::vector<std::pair<IRForm*, bool>> stack;
    for (NodeBase* n : graph.nodes)
        for (auto& [loc, ins] : LocWithIns(n))
            if (ins) stack.emplace_back(ins.get(), false);
    while (!stack.empty()) {
        auto [f, operands_done] = stack.back();
        stack.pop_back();
        if (!operands_done) {
            if (!seen.insert(f).second) continue;
            stack.emplace_back(f, true);
            for (auto& [id, v] : f->var_map)
                if (v) stack.emplace_back(v.get(), false);
            for (auto& r : f->get_rhs())
                if (r) stack.emplace_back(r.get(), false);
            continue;
        }
        auto* be = dynamic_cast<BinaryExpression*>(f);
        if (!be || (be->type != "I" && be->type != "Z") ||
            (be->op() != "&" && be->op() != "|" && be->op() != "^"))
            continue;
        bool boolean = true, any = false;
        for (const std::string& id : {be->arg1_id(), be->arg2_id()}) {
            auto it = be->var_map.find(id);
            const IRForm* a =
                it == be->var_map.end() ? nullptr : it->second.get();
            if (a && !dynamic_cast<const Constant*>(a) && a->get_type() == "Z")
                any = true;
            else if (!BitwiseBoolConstant(be->op(), "Z", a))
                boolean = false;
        }
        be->type = boolean && any ? "Z" : "I";
    }
}

}  // namespace dexkit::dad
