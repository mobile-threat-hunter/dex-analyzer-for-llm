// flow.cpp — see flow.h.

#include "flow.h"

#include <algorithm>
#include <set>

namespace dexkit::dad {

const std::string& TestOp(const IRForm* test) {
    static const std::string none;
    if (auto* c = dynamic_cast<const ConditionalExpression*>(test)) return c->op();
    if (auto* z = dynamic_cast<const ConditionalZExpression*>(test)) return z->op();
    return none;
}

// An integer division whose divisor may be zero.
static bool Divides(const BinaryExpression& e) {
    if ((e.op() != "/" && e.op() != "%") || e.get_type() == "F" || e.get_type() == "D")
        return false;
    auto it = e.var_map.find(e.arg2_id());
    auto* k = it == e.var_map.end() ? nullptr : dynamic_cast<const Constant*>(it->second.get());
    return !k || k->get_int_value() == 0;
}

Raises RaisedBy(const IRForm& ins) {
    if (dynamic_cast<const InvokeInstruction*>(&ins) ||
        dynamic_cast<const ThrowExpression*>(&ins))
        return Raises::Anything;
    Raises out = Raises::Nothing;
    if (dynamic_cast<const StaticInstruction*>(&ins) ||
        dynamic_cast<const StaticExpression*>(&ins) || dynamic_cast<const NewInstance*>(&ins))
        out = Raises::Error;
    if (auto* c = dynamic_cast<const Constant*>(&ins); c && (c->get_type() == "Ljava/lang/Class;" ||
                                                          c->get_type() == "Ljava/lang/String;"))
        out = Raises::Error;
    if (dynamic_cast<const ArrayStoreInstruction*>(&ins) ||
        dynamic_cast<const ArrayExpression*>(&ins) ||
        dynamic_cast<const MonitorEnterExpression*>(&ins) ||
        dynamic_cast<const MonitorExitExpression*>(&ins))
        out = Raises::Unchecked;
    if (auto* b = dynamic_cast<const BinaryExpression*>(&ins))
        out = Divides(*b)               ? Raises::Unchecked
              : b->op() == "instanceof" ? Raises::Error : out;
    if (dynamic_cast<const InstanceInstruction*>(&ins)) out = std::max(out, Raises::Unchecked);
    // `this` is never null, and null casts to anything.
    if (auto* f = dynamic_cast<const InstanceExpression*>(&ins)) {
        auto it = f->var_map.find(f->arg_id());
        if (it == f->var_map.end() || !dynamic_cast<const ThisParam*>(it->second.get()))
            out = std::max(out, Raises::Unchecked);
    }
    if (auto* c = dynamic_cast<const CheckCastExpression*>(&ins)) {
        auto it = c->var_map.find(c->arg_id());
        auto* k = it == c->var_map.end() ? nullptr : dynamic_cast<const Constant*>(it->second.get());
        if (c->clsdesc() == "Ljava/lang/Object;") return Raises::Nothing;
        if (!k || k->get_int_value() != 0 || k->get_type() == "Ljava/lang/String;" ||
            k->get_type() == "Ljava/lang/Class;")
            out = std::max(out, Raises::Unchecked);
    }
    return out;
}

Raises MayThrow(const IRForm& ins) {
    Raises out = RaisedBy(ins);
    if (out == Raises::Anything) return out;
    // An assignment keeps its right side out of `var_map`, or an old one in it.
    const auto rhs = ins.get_rhs();
    for (const auto& x : rhs)
        if (x && x.get() != &ins) out = std::max(out, MayThrow(*x));
    if (ins.GetLhsId() && !rhs.empty()) return out;
    for (const auto& [_, child] : ins.var_map)
        if (child && child.get() != &ins) out = std::max(out, MayThrow(*child));
    return out;
}

// What an instruction list writes: a clause's `catch (T v)` is its
// move-exception, and a void `return` is the end of the body.
std::vector<const IRForm*> Written(const std::vector<IRFormPtr>& ins) {
    std::vector<const IRForm*> out;
    for (const auto& i : ins) {
        if (dynamic_cast<const MoveExceptionExpression*>(i.get()) ||
            dynamic_cast<const NopExpression*>(i.get()))
            continue;
        if (auto* r = dynamic_cast<const ReturnInstruction*>(i.get()); r && !r->arg()) continue;
        out.push_back(i.get());
    }
    return out;
}

bool CatchesAll(const std::vector<std::string>& types) {
    return types.empty() ||
           std::find(types.begin(), types.end(), "Ljava/lang/Throwable;") != types.end();
}

// Whether a clause naming `type` can see what is raised.
bool Sees(const std::string& type, Raises raises) {
    const bool lang = type.rfind("Ljava/lang/", 0) == 0;
    auto ends = [&](std::string_view with) {
        return type.size() >= with.size() &&
               type.compare(type.size() - with.size(), with.size(), with) == 0;
    };
    if (raises == Raises::Anything) return true;
    // Another package's too: a class initializer throws its own.
    if (ends("Error;")) return true;
    return raises == Raises::Unchecked && lang && ends("Exception;");
}

bool Sees(const std::vector<std::string>& types, Raises raises) {
    if (raises == Raises::Nothing) return false;
    return CatchesAll(types) || std::any_of(types.begin(), types.end(), [&](const auto& t) {
               return Sees(t, raises);
           });
}

Variable* Operand(const RefExpression& r) {
    return r.var_map.empty() ? nullptr
                             : dynamic_cast<Variable*>(r.var_map.begin()->second.get());
}

namespace {

bool ReadBeside(const Flow& flow, const Variable& v, int n) {
    auto reads = [&](const IRFormPtr& x) {
        const auto used = x ? x->get_used_vars() : std::vector<std::string>{};
        return std::find(used.begin(), used.end(), v.Vid()) != used.end();
    };
    for (size_t i = 0; i < flow.nodes.size(); ++i) {
        const Flow::Node& f = flow.nodes[i];
        if (static_cast<int>(i) == n) continue;
        if (reads(f.test) || std::any_of(f.ins.begin(), f.ins.end(), reads)) return true;
    }
    return false;
}

// A handler that catches everything and only throws it again: what a
// `synchronized` body's is once its monitor-exit is dropped. The node of
// its throw, or -1. One whose exception other code reads too is not: a
// try-with-resources keeps the first exception that way.
int Rethrow(const Flow& flow, int n) {
    const Variable* caught = nullptr;
    for (size_t i = 0; n >= 0 && i <= flow.nodes.size(); ++i) {
        const Flow::Node& f = flow.nodes[n];
        for (const auto& x : f.ins)
            if (auto* m = dynamic_cast<const MoveExceptionExpression*>(x.get()))
                caught = Operand(*m);
        const auto w = Written(f.ins);
        if (f.kind == Flow::Kind::Throw) {
            auto* t = w.size() == 1 ? dynamic_cast<const ThrowExpression*>(w[0]) : nullptr;
            return t && caught && Operand(*t) == caught && !ReadBeside(flow, *caught, n) ? n
                                                                                         : -1;
        }
        if (f.kind != Flow::Kind::Stmt || !w.empty()) return -1;
        n = f.next;
    }
    return -1;
}

// Removes the handlers above, whose `try` is not written: an exception they see
// goes on to the handlers of their throw.
void DropRethrows(Flow& flow) {
    std::vector<int> at(flow.nodes.size(), -1);
    for (const Flow::Node& f : flow.nodes)
        for (const auto& h : f.handlers)
            if (at[h.target] < 0 && CatchesAll(h.types)) {
                const int n = Rethrow(flow, h.target);
                // Not one that catches its own throw: it never ends.
                if (n < 0 || std::any_of(flow.nodes[n].handlers.begin(),
                                         flow.nodes[n].handlers.end(),
                                         [&](const auto& o) { return o.target == h.target; }))
                    continue;
                at[h.target] = n;
                flow.nodes[n].rethrows = true;
            }
    // One `synchronized` in another: the outer one's handler is the inner's next.
    std::vector<std::vector<Flow::Handler>> kept(flow.nodes.size());
    for (size_t i = 0; i < flow.nodes.size(); ++i) {
        std::set<int> passed{static_cast<int>(i)};
        for (int n = static_cast<int>(i); n >= 0;) {
            int to = -1;
            for (const auto& h : flow.nodes[n].handlers) {
                to = CatchesAll(h.types) ? at[h.target] : -1;
                if (to >= 0) break;
                kept[i].push_back(h);
            }
            n = passed.insert(to).second ? to : -1;
        }
    }
    for (size_t i = 0; i < flow.nodes.size(); ++i) flow.nodes[i].handlers = std::move(kept[i]);
}

}  // namespace

std::shared_ptr<const Flow> CaptureFlow(const Graph& graph, bool initializer) {
    auto flow = std::make_shared<Flow>();
    flow->initializer = initializer;
    for (NodeBase* n : graph.rpo)
        if (auto* bb = dynamic_cast<BasicBlock*>(n)) {
            flow->index.emplace(n, static_cast<int>(flow->nodes.size()));
            flow->nodes.emplace_back().block = bb;
        }
    auto at = [&](const NodeBase* n) {
        auto it = flow->index.find(n);
        return it == flow->index.end() ? -1 : it->second;
    };
    flow->entry = at(graph.entry);
    for (Flow::Node& f : flow->nodes) {
        BasicBlock* bb = f.block;
        f.ins = bb->get_ins();
        const auto sucs = graph.sucs(bb);
        if (auto* c = dynamic_cast<CondBlock*>(bb)) {
            f.kind = Flow::Kind::Cond;
            f.on_true = at(c->true_branch);
            f.on_false = at(c->false_branch);
        } else if (auto* s = dynamic_cast<SwitchBlock*>(bb)) {
            f.kind = Flow::Kind::Switch;
            for (NodeBase* k : s->cases) {
                auto keys = s->node_to_case.find(k);
                if (keys != s->node_to_case.end())
                    f.cases.emplace_back(keys->second, at(k));
            }
            f.fallback = at(s->default_case);
        } else if (dynamic_cast<ReturnBlock*>(bb)) {
            f.kind = Flow::Kind::Return;
        } else if (dynamic_cast<ThrowBlock*>(bb)) {
            f.kind = Flow::Kind::Throw;
        } else if (!sucs.empty()) {
            f.next = at(sucs[0]);
        }
        if ((f.kind == Flow::Kind::Cond || f.kind == Flow::Kind::Switch) && !f.ins.empty()) {
            f.test = f.ins.back();
            f.ins.pop_back();
            f.op = TestOp(f.test.get());
        }
        // SplitIfNodes gives the catch edges to the statements it splits off a
        // condition and leaves the condition none.
        const NodeBase* covered = bb;
        if (auto* c = dynamic_cast<CondBlock*>(bb))
            if (c->split_from) covered = c->split_from;
        auto ce = graph.catch_edges.find(const_cast<NodeBase*>(covered));
        if (ce == graph.catch_edges.end()) continue;
        for (NodeBase* h : ce->second) {
            auto* hb = dynamic_cast<BasicBlock*>(h);
            if (hb) f.handlers.push_back({hb->catch_alternatives, at(h)});
        }
    }
    DropRethrows(*flow);
    return flow;
}

namespace {

// The tree as a graph of steps. Only Block, Test and Switch do anything.
struct Step {
    enum class Kind { Empty, Block, Test, Switch, End };
    Kind kind = Kind::Empty;
    int next = -1;
    const Region* region = nullptr;
    const Test* test = nullptr;
    int on_true = -1, on_false = -1;  // Test
    std::vector<int> cases;           // Switch: the entry of each kid
    int scope = -1;                   // innermost try
};

struct TryScope {
    int outer = -1;
    const Region* region = nullptr;
    std::vector<int> clauses;  // entry step of each
};

class Checker {
public:
    Checker(const Flow& flow, const Region& root) : flow_(flow) {
        end_ = New(Step::Kind::End);
        entry_ = Build(root, end_);
    }

    std::string Run() {
        Push(entry_, flow_.entry);
        while (!work_.empty() && why_.empty()) {
            auto [s, n] = work_.back();
            work_.pop_back();
            Match(s, n);
        }
        return why_;
    }

private:
    int New(Step::Kind k) {
        steps_.push_back({});
        steps_.back().kind = k;
        steps_.back().scope = scope_;
        return static_cast<int>(steps_.size()) - 1;
    }

    int Build(const Region& r, int next) {
        switch (r.kind) {
            case Region::Kind::Seq: {
                for (size_t i = r.kids.size(); i-- > 0;) next = Build(*r.kids[i], next);
                return next;
            }
            case Region::Kind::Decl:
                return next;
            case Region::Kind::Stmts: {
                if (!r.node) return next;  // a clause handing its exception over
                const int s = New(Step::Kind::Block);
                steps_[s].region = &r;
                // `static { }` leaves a tail `return` out and runs on.
                const bool ends = dynamic_cast<const ThrowBlock*>(r.node) ||
                                  (dynamic_cast<const ReturnBlock*>(r.node) &&
                                   !(flow_.initializer && r.tail));
                steps_[s].next = ends ? end_ : next;
                return s;
            }
            case Region::Kind::If: {
                const int t = Build(*r.kids[0], next);
                const int f = r.same_target ? t
                              : r.kids.size() > 1 ? Build(*r.kids[1], next) : next;
                return Tests(*r.test, t, f);
            }
            case Region::Kind::Loop: {
                // A back edge goes through `again`, made before the body.
                const int again = New(Step::Kind::Empty);
                jumps_[&r] = {next, again};
                const int body = Build(*r.kids[0], again);
                int start = body;
                if (r.loop == Region::LoopKind::Pretest) start = Tests(*r.test, body, next);
                steps_[again].next = r.loop == Region::LoopKind::Posttest
                                         ? (r.test ? Tests(*r.test, body, next) : body)
                                         : start;
                return start;
            }
            case Region::Kind::Block:
                jumps_[&r] = {next, -1};
                return Build(*r.kids[0], next);
            case Region::Kind::Switch: {
                jumps_[&r] = {next, -1};
                std::vector<int> cases(r.kids.size());
                int fall = next;
                for (size_t i = r.kids.size(); i-- > 0;) fall = cases[i] = Build(*r.kids[i], fall);
                const int s = New(Step::Kind::Switch);
                steps_[s].region = &r;
                steps_[s].cases = std::move(cases);
                steps_[s].next = next;
                return s;
            }
            case Region::Kind::Try: {
                const int id = static_cast<int>(tries_.size());
                tries_.push_back({scope_, &r, {}});
                for (size_t i = 1; i < r.kids.size(); ++i) {
                    const int c = Build(*r.kids[i], next);
                    tries_[id].clauses.push_back(c);
                }
                scope_ = id;
                const int body = Build(*r.kids[0], next);
                scope_ = tries_[id].outer;
                return body;
            }
            case Region::Kind::Jump: {
                auto it = jumps_.find(r.target);
                if (it == jumps_.end()) { why_ = "jump: no target"; return next; }
                return r.is_continue ? it->second.second : it->second.first;
            }
        }
        return next;
    }

    int Tests(const Test& t, int on_true, int on_false) {
        if (t.right) {
            const int r = Tests(*t.right, on_true, on_false);
            return t.isand ? Tests(*t.left, r, on_false) : Tests(*t.left, on_true, r);
        }
        const int s = New(Step::Kind::Test);
        steps_[s].test = &t;
        steps_[s].on_true = on_true;
        steps_[s].on_false = on_false;
        return s;
    }

    // A `return` that `static { }` leaves out, so that its code runs on.
    bool Falls(const Step& x) const {
        return flow_.initializer && x.kind == Step::Kind::Block && x.region->tail &&
               Written(x.region->ins).empty();
    }

    // Steps over whatever does nothing. -2: loops for ever doing nothing.
    int SkipStep(int s) const {
        for (size_t i = 0; i <= steps_.size(); ++i) {
            const Step& x = steps_[s];
            if (x.kind == Step::Kind::Block && Written(x.region->ins).empty() &&
                !dynamic_cast<const ReturnBlock*>(x.region->node))
                s = x.next;
            else if (x.kind == Step::Kind::Empty || Falls(x)) s = x.next;
            else return s;
            if (s < 0) return s;
        }
        return -2;
    }
    int SkipNode(int n) const {
        for (size_t i = 0; i <= flow_.nodes.size(); ++i) {
            if (n < 0) return n;
            const Flow::Node& x = flow_.nodes[n];
            if (x.kind != Flow::Kind::Stmt || !Written(x.ins).empty()) return n;
            n = x.next;
        }
        return -2;
    }

    void Push(int s, int n) {
        s = SkipStep(s);
        n = SkipNode(n);
        if (n >= 0) {
            const Flow::Node& f = flow_.nodes[n];
            if (f.kind == Flow::Kind::Return && Written(f.ins).empty()) n = kReturn;
        }
        if (seen_.insert({s, n}).second) work_.push_back({s, n});
    }

    void Fail(std::string what) { if (why_.empty()) why_ = std::move(what); }
    std::string Name(int n) const { return n < 0 ? "end" : flow_.nodes[n].block->name; }

    void Match(int s, int n) {
        if (s == -2 || n == -2) {
            if (s != n) Fail("flow: one side loops for ever at " + Name(n));
            return;
        }
        if (s < 0) { Fail("flow: tree runs off"); return; }
        const Step& x = steps_[s];
        // A void return block, written or left out.
        const bool returns = x.kind == Step::Kind::Block && Written(x.region->ins).empty();
        if (n == kReturn || x.kind == Step::Kind::End || returns) {
            if (n != kReturn) Fail("flow: tree ends, code continues at " + Name(n));
            else if (x.kind != Step::Kind::End && !returns) Fail("flow: tree continues past a return");
            else if (returns && flow_.initializer) Fail("clinit: return");
            return;
        }
        if (n < 0) { Fail("flow: code runs off"); return; }
        const Flow::Node& f = flow_.nodes[n];
        switch (x.kind) {
            case Step::Kind::Block: {
                const auto want = Written(f.ins);
                if (x.region->node != f.block || Written(x.region->ins) != want) {
                    Fail("flow: tree writes " + x.region->node->name + ", code runs " + Name(n));
                    return;
                }
                Raises raises = Raises::Nothing;
                for (const IRForm* i : want) raises = std::max(raises, MayThrow(*i));
                Handlers(x.scope, f, raises);
                if (f.kind == Flow::Kind::Switch) { MatchSwitch(x.next, n); return; }
                if (f.kind == Flow::Kind::Stmt) Push(x.next, f.next);
                if (f.kind == Flow::Kind::Return && flow_.initializer) {
                    if (x.region->tail) Push(x.next, kReturn);
                    else Fail("clinit: return");
                }
                return;
            }
            case Step::Kind::Test: {
                if (f.kind != Flow::Kind::Cond || x.test->origin != f.block) {
                    Fail("flow: tree tests " + (x.test->origin ? x.test->origin->name : "?") +
                         ", code runs " + Name(n));
                    return;
                }
                if (f.test) Handlers(x.scope, f, MayThrow(*f.test));
                const bool same = TestOp(x.test->leaf.get()) == f.op;
                Push(x.on_true, same ? f.on_true : f.on_false);
                Push(x.on_false, same ? f.on_false : f.on_true);
                return;
            }
            case Step::Kind::Switch: {
                if (!Written(f.ins).empty()) { Fail("flow: switch without its head"); return; }
                MatchSwitch(s, n);
                return;
            }
            default: return;
        }
    }

    void MatchSwitch(int s, int n) {
        s = SkipStep(s);
        const Flow::Node& f = flow_.nodes[n];
        if (s < 0 || steps_[s].kind != Step::Kind::Switch || steps_[s].region->node != f.block) {
            Fail("flow: expected switch " + Name(n));
            return;
        }
        const Step x = steps_[s];
        if (f.test) Handlers(x.scope, f, MayThrow(*f.test));
        std::unordered_map<int64_t, int> at;
        int fallback = x.next;
        for (size_t i = 0; i < x.region->cases.size(); ++i) {
            for (int64_t k : x.region->cases[i].keys)
                if (!at.emplace(k, x.cases[i]).second) Fail("switch: duplicate label");
            if (x.region->cases[i].is_default) fallback = x.cases[i];
        }
        for (const auto& [keys, target] : f.cases)
            for (int64_t k : keys) {
                auto it = at.find(k);
                Push(it == at.end() ? fallback : it->second, target);
            }
        Push(fallback, f.fallback);
    }

    // The clauses that see an exception raised in `scope`, innermost first,
    // against the block's own list, which is in that order too.
    void Handlers(int scope, const Flow::Node& f, Raises raises) {
        if (raises == Raises::Nothing) return;
        std::set<std::string> caught;
        auto fresh = [&](std::vector<std::string> types) {
            if (CatchesAll(types)) return std::vector<std::string>{"*"};
            types.erase(std::remove_if(types.begin(), types.end(),
                                       [&](const std::string& t) {
                                           return caught.count(t) != 0 || !Sees(t, raises);
                                       }),
                        types.end());
            return types;
        };
        // One row per type, so that how the types are grouped does not matter.
        std::vector<std::pair<std::string, int>> want, have;
        auto add = [&](auto& list, const std::vector<std::string>& types, int to) {
            for (const auto& t : fresh(types)) {
                caught.insert(t);
                list.emplace_back(t, to);
            }
            return list.empty() || list.back().first != "*";
        };
        for (const auto& h : f.handlers)
            if (!add(want, h.types, h.target)) break;
        caught.clear();
        for (bool more = true; more && scope >= 0; scope = tries_[scope].outer) {
            const TryScope& t = tries_[scope];
            for (size_t i = 0; more && i < t.clauses.size(); ++i) {
                const int body = SkipStep(t.clauses[i]);
                if (body >= 0 && steps_[body].kind == Step::Kind::Block &&
                    CatchesAll(t.region->catches[i]->catch_alternatives)) {
                    auto at = flow_.index.find(steps_[body].region->node);
                    if (at != flow_.index.end() && flow_.nodes[at->second].rethrows) break;
                }
                more = add(have, t.region->catches[i]->catch_alternatives, t.clauses[i]);
            }
        }
        const std::string where = " at " + f.block->name;
        if (want.size() > have.size()) return Fail("handler: missing" + where);
        if (want.size() < have.size()) return Fail("handler: extra" + where);
        for (size_t i = 0; i < want.size(); ++i) {
            if (want[i].first != have[i].first) return Fail("handler: types" + where);
            Push(have[i].second, want[i].second);
        }
    }

    static constexpr int kReturn = -3;
    const Flow& flow_;
    std::vector<Step> steps_;
    std::vector<TryScope> tries_;
    std::unordered_map<const Region*, std::pair<int, int>> jumps_;  // break, continue
    int scope_ = -1;
    int entry_ = -1, end_ = -1;
    std::set<std::pair<int, int>> seen_;
    std::vector<std::pair<int, int>> work_;
    std::string why_;
};

}  // namespace

std::string CheckRegions(const Flow& flow, const Region& root) {
    return Checker(flow, root).Run();
}

}  // namespace dexkit::dad
