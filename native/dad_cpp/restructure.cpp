// restructure.cpp — a statement tree for any reducible method.
//
// Beyond-DAD. PlanRegions keeps DAD's tree wherever it says what the bytecode
// does (flow.h CheckRegions). Where it does not, this one is built instead,
// from the control flow captured before structuring.
//
// The shape is Ramsey's "Beyond Relooper" (ICFP 2022): code nests along the
// dominator tree, and a block with several predecessors is written after the
// code of its immediate dominator. Every jump starts out as a Goto naming its
// target. Three steps then run over the finished tree:
//   Wrap     puts the runs of code that share a handler list into `try`s;
//   Resolve  turns each Goto into nothing (control falls there anyway), a
//            `break` / `continue`, or a `break` out of a labeled block;
//   Tidy     folds the loops whose first or last statement is their test.

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <stdexcept>

#include "flow.h"

namespace dexkit::dad {

namespace {

constexpr int kNone = -1;
constexpr int kEnd = -2;

struct Unstructured : std::runtime_error {
    using std::runtime_error::runtime_error;
};

using Layer = std::vector<int>;  // the handlers of one `try`, in clause order
using Layers = std::vector<Layer>;  // outermost first

// A condition over the tests of the blocks it was folded from.
struct Cond {
    int leaf = kNone;
    bool isand = false;
    std::shared_ptr<const Cond> left, right;
};

struct Tree;
using Seq = std::vector<std::unique_ptr<Tree>>;

struct Tree {
    enum class Kind { Code, Goto, Mark, If, Loop, Switch, Try, Block };
    Tree(Kind k, int n) : kind(k), node(n) {}
    Kind kind;
    int node;  // Goto: the target. Mark: the block written next.
    // Loop / Block: one. If: the true and the false arm. Switch: the cases.
    // Try: the body, then the clauses.
    std::vector<Seq> kids;
    bool negated = false;            // If / tested Loop
    std::vector<int> entry;          // Switch: what each case runs first
    Layer handlers;                  // Try
    Region::LoopKind loop = Region::LoopKind::Endless;
    const Tree* target = nullptr;    // Goto, resolved: what it leaves or restarts
    bool is_continue = false;
    const Tree* from = nullptr;      // Mark: the first jump that needs a label
};

struct Node {
    Flow::Kind kind = Flow::Kind::Stmt;
    std::shared_ptr<const Cond> cond;
    int next = kNone, on_true = kNone, on_false = kNone;
    std::vector<std::pair<std::vector<int64_t>, int>> cases;
    int fallback = kNone;
    bool raises = false;
    bool visible = false;  // some clause of the method can see what it raises
    bool seen = false;  // a handler in `layers` can see what it raises
    Layers layers;

    std::vector<int> Targets() const {
        switch (kind) {
            case Flow::Kind::Stmt: return {next};
            case Flow::Kind::Cond: return {on_true, on_false};
            case Flow::Kind::Switch: {
                std::vector<int> out;
                for (const auto& c : cases)
                    if (std::find(out.begin(), out.end(), c.second) == out.end())
                        out.push_back(c.second);
                if (std::find(out.begin(), out.end(), fallback) == out.end())
                    out.push_back(fallback);
                return out;
            }
            default: return {};
        }
    }
};

// ---- names -------------------------------------------------------------------

// The variable `x` assigns.
Variable* Target(const IRForm& x) {
    const auto id = x.GetLhsId();
    if (!id) return nullptr;
    auto it = x.var_map.find(*id);
    auto* v = it == x.var_map.end() ? nullptr : dynamic_cast<Variable*>(it->second.get());
    return v && !dynamic_cast<Param*>(v) ? v : nullptr;
}
void Reads(const IRForm* x, const std::set<std::string>& live,
           std::vector<Variable*>& out) {
    if (auto* v = dynamic_cast<const Variable*>(x)) {
        if (!dynamic_cast<const Param*>(v) && live.count(v->Vid()))
            out.push_back(const_cast<Variable*>(v));
        return;
    }
    for (const auto& rhs : x->get_rhs())
        if (rhs && rhs.get() != x) Reads(rhs.get(), live, out);
    if (x->GetLhsId() && !x->get_rhs().empty()) return;
    for (const auto& [_, c] : x->var_map)
        if (c && c.get() != x) Reads(c.get(), live, out);
}
// The variables `x` reads. var_map keeps operands that were replaced, so
// only the ids get_used_vars() still names count.
void Reads(const IRForm* x, std::vector<Variable*>& out) {
    if (!x) return;
    const auto live = x->get_used_vars();
    Reads(x, {live.begin(), live.end()}, out);
}
void Collect(const IRForm* x, std::vector<Variable*>& out) {
    if (!x) return;
    Reads(x, out);
    if (Variable* v = Target(*x)) out.push_back(v);
}
void Collect(const Test& t, std::vector<Variable*>& out) {
    if (t.left) Collect(*t.left, out);
    if (t.right) Collect(*t.right, out);
    Collect(t.leaf.get(), out);
}
using Names = std::map<std::string, Variable*>;
void Add(Names& to, const std::vector<Variable*>& vars) {
    for (Variable* v : vars) to.emplace(v->name, v);
}

// What `r` itself names, outside its kids.
Names Head(const Region& r) {
    std::vector<Variable*> vars;
    for (const auto& x : r.ins) Collect(x.get(), vars);
    if (r.test) Collect(*r.test, vars);
    Names n;
    Add(n, vars);
    return n;
}
bool Writes(const IRForm& x, const std::string& name) {
    const Variable* l = Target(x);
    return l && l->name == name;
}

Variable* Bound(const CatchBlock& c) {
    if (!c.exception_ins || c.exception_ins->var_map.empty()) return nullptr;
    return dynamic_cast<Variable*>(c.exception_ins->var_map.begin()->second.get());
}

// The variable binding kid `i` of `r`, when that is a catch clause.
Variable* BoundBy(const Region& r, size_t i) {
    return r.kind == Region::Kind::Try && i ? Bound(*r.catches[i - 1]) : nullptr;
}

// Walks `r` as the text is read, `in` holding the variables declared so far in
// the scopes around it. A name's first write declares it (Writer: `declared`).
class ScopeChecker {
public:
    std::string Run(const Region& root) {
        Visit(root, {});
        return bad_;
    }

private:
    void Use(const std::vector<Variable*>& vars, const std::set<std::string>& in) {
        for (const Variable* v : vars)
            if (!in.count(v->name) && bad_.empty()) bad_ = v->name;
    }
    // Returns what is in scope after `r`, in the scope `r` is in.
    std::set<std::string> Visit(const Region& r, std::set<std::string> in) {
        if (r.kind == Region::Kind::Decl && declared_.insert(r.var->name).second)
            in.insert(r.var->name);
        for (const auto& x : r.ins) {
            // The parameter of a clause, where none is written.
            if (auto* m = dynamic_cast<const MoveExceptionExpression*>(x.get()); m && bad_.empty())
                bad_ = m->GetLhsId().value_or("exception");
            std::vector<Variable*> read;
            Reads(x.get(), read);
            Use(read, in);
            Variable* v = Target(*x);
            if (v && declared_.insert(v->name).second) in.insert(v->name);
            if (v) Use({v}, in);
        }
        std::vector<Variable*> tested;
        if (r.test) Collect(*r.test, tested);
        const bool last = r.kind == Region::Kind::Loop && r.loop == Region::LoopKind::Posttest;
        if (!last) Use(tested, in);
        std::set<std::string> scope = in;
        for (size_t i = 0; i < r.kids.size(); ++i) {
            const Region& kid = *r.kids[i];
            if (r.kind == Region::Kind::Seq && kid.kind != Region::Kind::Seq) {
                scope = Visit(kid, std::move(scope));
                continue;
            }
            std::set<std::string> own = r.kind == Region::Kind::Seq ? scope : in;
            if (const Variable* v = BoundBy(r, i)) {
                // A parameter the handler writes is the method's, not the clause's.
                if ((!own.insert(v->name).second || dynamic_cast<const Param*>(v)) &&
                    bad_.empty())
                    bad_ = v->name;
                declared_.insert(v->name);
            }
            own = Visit(kid, std::move(own));
            if (r.kind == Region::Kind::Seq) scope = std::move(own);
        }
        if (last) Use(tested, in);
        return r.kind == Region::Kind::Seq ? scope : in;
    }

    std::set<std::string> declared_;
    std::string bad_;
};

class Builder {
public:
    explicit Builder(const Flow& flow) : flow_(flow) {}

    std::unique_ptr<Region> Run() {
        Load();
        FoldConditions();
        Order();
        Dominate();
        Loops();
        Layering();
        // A handler is written in the clause of its `try`, unless two `try`s
        // need it or some of its code must be outside a `try` that one is in.
        // Then it comes after them, and their clauses jump to it. Which ones
        // do is known only once the code is laid out.
        for (size_t i = 0; i <= nodes_.size(); ++i) {
            Place();
            uses_.assign(nodes_.size(), 0);
            escapes_.assign(nodes_.size(), false);
            Seq body;
            Write(entry_, body);
            body.push_back(Make(Tree::Kind::Mark, kEnd));
            Wrap(body, {});
            // One inside another's code is laid out as often as that one is.
            std::vector<int> found;
            for (int h : order_)
                if ((uses_[h] > 1 || escapes_[h]) && !apart_[h] &&
                    std::none_of(found.begin(), found.end(),
                                 [&](int f) { return Dominates(f, h); }))
                    found.push_back(h);
            for (int h : found) apart_[h] = true;
            if (!found.empty()) continue;
            Resolve(body, kNone);
            Label(body);
            Tidy(body);
            auto root = std::make_unique<Region>(Region::Kind::Seq);
            Convert(body, *root);
            NameJumps();
            // A `return` copied to every jump that reached it is left behind.
            // Kept until the end: names_ goes by address.
            const auto dead = Prune(*root, flow_.initializer, true);
            BindExceptions(*root);
            Declare(*root);
            return root;
        }
        throw Unstructured("handlers");
    }

private:
    static std::unique_ptr<Tree> Make(Tree::Kind k, int n) { return std::make_unique<Tree>(k, n); }
    static bool Has(const Layer& l, int h) { return std::find(l.begin(), l.end(), h) != l.end(); }

    // ---- the graph ---------------------------------------------------------

    // `static { }` has no `return`: its code runs off the end instead.
    bool Leaves(int n) const {
        return flow_.initializer && flow_.nodes[n].kind == Flow::Kind::Return;
    }

    // The first block from `n` on that does something. A handler is kept: it
    // binds the exception.
    int Skip(int n) const {
        for (size_t i = 0; n >= 0 && i <= flow_.nodes.size(); ++i) {
            const Flow::Node& f = flow_.nodes[n];
            if (Leaves(n) && Written(f.ins).empty()) return kEnd;
            if (f.kind != Flow::Kind::Stmt || handler_[n] || !Written(f.ins).empty()) return n;
            if (f.next == n) return n;
            n = f.next;
        }
        if (n < 0) throw Unstructured("runs off");
        return n;  // an empty loop
    }

    void Load() {
        nodes_.resize(flow_.nodes.size());
        handler_.assign(nodes_.size(), false);
        apart_.assign(nodes_.size(), false);
        // What no clause of the method can see is as good as not raised.
        std::map<Raises, bool> sees;
        for (const auto& f : flow_.nodes)
            for (const auto& h : f.handlers) {
                handler_.at(h.target) = true;
                for (Raises r : {Raises::Error, Raises::Unchecked, Raises::Anything})
                    sees[r] = sees[r] || Sees(h.types, r);
            }
        for (size_t i = 0; i < nodes_.size(); ++i) {
            const Flow::Node& f = flow_.nodes[i];
            Node& n = nodes_[i];
            n.kind = f.kind;
            Raises r = f.test ? MayThrow(*f.test) : Raises::Nothing;
            for (const auto& x : f.ins) r = std::max(r, MayThrow(*x));
            n.raises = r != Raises::Nothing;
            n.visible = sees[r];
            for (const auto& h : f.handlers) n.seen = n.seen || Sees(h.types, r);
            switch (f.kind) {
                case Flow::Kind::Stmt: n.next = Skip(f.next); break;
                case Flow::Kind::Return:
                    if (Leaves(static_cast<int>(i))) {
                        n.kind = Flow::Kind::Stmt;
                        n.next = kEnd;
                    }
                    break;
                case Flow::Kind::Cond: {
                    if (!f.ins.empty()) throw Unstructured("condition");
                    n.on_true = Skip(f.on_true);
                    n.on_false = Skip(f.on_false);
                    auto c = std::make_shared<Cond>();
                    c->leaf = static_cast<int>(i);
                    n.cond = c;
                    break;
                }
                case Flow::Kind::Switch:
                    for (const auto& [keys, t] : f.cases) n.cases.emplace_back(keys, Skip(t));
                    n.fallback = Skip(f.fallback);
                    break;
                default: break;
            }
        }
        entry_ = Skip(flow_.entry);
        if (entry_ < 0) throw Unstructured("empty");
    }

    // `a && b` / `a || b`: a test whose one branch is another test nothing else
    // reaches, sharing a target with it.
    void FoldConditions() {
        std::vector<int> preds(nodes_.size(), 0);
        ++preds[entry_];
        for (const auto& n : nodes_)
            for (int t : n.Targets())
                if (t >= 0) ++preds[t];
        for (size_t i = 0; i < nodes_.size(); ++i)
            for (const auto& h : flow_.nodes[i].handlers) ++preds[h.target];
        auto fits = [&](int a, int b) {
            return b >= 0 && b != a && nodes_[b].kind == Flow::Kind::Cond && preds[b] == 1 &&
                   nodes_[b].on_true != b && nodes_[b].on_false != b &&
                   SameHandlers(flow_.nodes[a], flow_.nodes[b]);
        };
        for (bool changed = true; changed;) {
            changed = false;
            for (size_t i = 0; i < nodes_.size(); ++i) {
                Node& a = nodes_[i];
                if (a.kind != Flow::Kind::Cond || a.on_true == a.on_false) continue;
                const int self = static_cast<int>(i);
                if (fits(self, a.on_true) && nodes_[a.on_true].on_false == a.on_false)
                    Fold(a, nodes_[a.on_true], true);
                else if (fits(self, a.on_false) && nodes_[a.on_false].on_true == a.on_true)
                    Fold(a, nodes_[a.on_false], false);
                else if (fits(self, a.on_true) && nodes_[a.on_true].on_true == a.on_false)
                    Fold(a, Flipped(nodes_[a.on_true]), true);
                else if (fits(self, a.on_false) && nodes_[a.on_false].on_false == a.on_true)
                    Fold(a, Flipped(nodes_[a.on_false]), false);
                else continue;
                // One of the two edges to the shared target is gone.
                if (const int t = isand_ ? a.on_false : a.on_true; t >= 0) --preds[t];
                changed = true;
            }
        }
    }
    static bool SameHandlers(const Flow::Node& a, const Flow::Node& b) {
        return std::equal(a.handlers.begin(), a.handlers.end(), b.handlers.begin(),
                          b.handlers.end(),
                          [](const auto& x, const auto& y) { return x.target == y.target; });
    }
    static std::shared_ptr<const Cond> Not(const std::shared_ptr<const Cond>& c) {
        auto n = std::make_shared<Cond>();
        n->left = c;  // `right` stays empty
        return n;
    }
    static Node Flipped(Node n) {
        n.cond = Not(n.cond);
        std::swap(n.on_true, n.on_false);
        return n;
    }
    void Fold(Node& a, const Node& b, bool isand) {
        auto c = std::make_shared<Cond>();
        c->isand = isand_ = isand;
        c->left = a.cond;
        c->right = b.cond;
        (isand ? a.on_true : a.on_false) = isand ? b.on_true : b.on_false;
        a.raises = a.raises || b.raises;
        a.seen = a.seen || b.seen;
        a.visible = a.visible || b.visible;
        a.cond = c;
    }

    // Reverse post-order over the edges that can be taken, a handler's from
    // any block it covers that can raise.
    void Order() {
        succ_.assign(nodes_.size(), {});
        pred_.assign(nodes_.size(), {});
        rank_.assign(nodes_.size(), kNone);
        for (size_t i = 0; i < nodes_.size(); ++i) {
            for (int t : nodes_[i].Targets())
                if (t >= 0) succ_[i].push_back(t);
            normal_.push_back(succ_[i].size());
            if (nodes_[i].raises)
                for (const auto& h : flow_.nodes[i].handlers) succ_[i].push_back(h.target);
        }
        std::vector<std::pair<int, std::vector<int>>> stack;
        std::vector<bool> seen(nodes_.size(), false);
        auto open = [&](int n) {
            seen[n] = true;
            auto s = succ_[n];
            // The earlier block last, so that it comes first in the order.
            std::sort(s.begin(), s.end());
            stack.emplace_back(n, std::move(s));
        };
        open(entry_);
        while (!stack.empty()) {
            auto& [n, todo] = stack.back();
            if (todo.empty()) {
                order_.push_back(n);
                stack.pop_back();
                continue;
            }
            const int t = todo.back();
            todo.pop_back();
            if (!seen[t]) open(t);
        }
        std::reverse(order_.begin(), order_.end());
        for (size_t i = 0; i < order_.size(); ++i) rank_[order_[i]] = static_cast<int>(i);
        for (int n : order_)
            for (int t : succ_[n]) pred_[t].push_back(n);
    }

    void Dominate() {
        idom_.assign(nodes_.size(), kNone);
        idom_[entry_] = entry_;
        for (bool changed = true; changed;) {
            changed = false;
            for (int n : order_) {
                if (n == entry_) continue;
                int d = kNone;
                for (int p : pred_[n])
                    if (idom_[p] != kNone) d = d == kNone ? p : Common(d, p);
                if (d != idom_[n]) { idom_[n] = d; changed = true; }
            }
        }
        // Each block's position in a walk of the dominator tree, and the last
        // position below it. A block comes after its dominator in order_.
        std::vector<int> size(nodes_.size(), 1), next(nodes_.size(), 0);
        for (size_t i = order_.size(); i-- > 1;) size[idom_[order_[i]]] += size[order_[i]];
        first_.assign(nodes_.size(), kNone);
        last_.assign(nodes_.size(), kNone);
        for (int n : order_) {
            if (n == entry_) first_[n] = 0;
            else first_[n] = next[idom_[n]], next[idom_[n]] += size[n];
            next[n] = first_[n] + 1;
            last_[n] = first_[n] + size[n] - 1;
        }
        // What code outside it runs on into.
        entered_.assign(nodes_.size(), false);
        for (int p : order_)
            for (size_t i = 0; i < normal_[p]; ++i)
                if (!Dominates(succ_[p][i], p)) entered_[succ_[p][i]] = true;
    }
    int Common(int a, int b) const {
        while (a != b) {
            while (rank_[a] > rank_[b]) a = idom_[a];
            while (rank_[b] > rank_[a]) b = idom_[b];
        }
        return a;
    }
    bool Dominates(int a, int b) const {
        if (rank_[a] == kNone || rank_[b] == kNone) return false;  // nothing reaches it
        return first_[a] <= first_[b] && first_[b] <= last_[a];
    }

    void Loops() {
        body_.assign(nodes_.size(), {});
        for (int n : order_)
            for (int t : succ_[n]) {
                if (rank_[t] > rank_[n]) continue;
                if (!Dominates(t, n)) throw Unstructured("irreducible");
                auto& in = body_[t];
                if (in.empty()) in.assign(nodes_.size(), false);
                in[t] = true;
                std::vector<int> work{n};
                while (!work.empty()) {
                    const int x = work.back();
                    work.pop_back();
                    if (in[x]) continue;
                    in[x] = true;
                    for (int p : pred_[x]) work.push_back(p);
                }
            }
    }
    bool InLoop(int header, int n) const { return !body_[header].empty() && body_[header][n]; }

    // Whether everything `n` dominates ends the method there.
    bool Ends(int n) const {
        for (int x : order_)
            if (Dominates(n, x))
                for (size_t i = 0; i < succ_[x].size(); ++i)
                    if (!Dominates(n, succ_[x][i])) return false;
        return true;
    }

    // Whether `n` is part of the handler `h`. One that other code runs on into
    // is an empty clause, and what it dominates comes after the `try`.
    bool InHandler(int h, int n) const {
        return Dominates(h, n) && !entered_[h];
    }

    // Whether the clause `h` has to be written in the code of the handler
    // `inner`: it goes on there, or into a loop there, its own included.
    bool StaysIn(int inner, int h) const {
        for (int x : order_) {
            if (InHandler(inner, x) && InLoop(x, h)) return true;
            if (!Dominates(h, x)) continue;
            for (size_t i = 0; i < normal_[x]; ++i) {
                const int t = succ_[x][i];
                if (Dominates(inner, t) && !Dominates(h, t) && !Copied(t)) return true;
            }
        }
        return false;
    }

    // Code whose handler already catches all that a `try` around the handler
    // could is inside that `try` too: a compiler leaves the outer one out.
    void Enclose() {
        handlers_.clear();
        for (const auto& f : flow_.nodes) handlers_.push_back(f.handlers);
        auto has = [&](int n, int target) {
            const auto& hs = flow_.nodes[n].handlers;
            return std::any_of(hs.begin(), hs.end(), [&](const auto& h) { return h.target == target; });
        };
        std::map<int, std::vector<int>> codes;  // handler -> its visible code
        for (int n : order_) {
            if (handlers_[n].empty()) continue;
            const int inner = handlers_[n].back().target;
            const auto [it, fresh] = codes.try_emplace(inner);
            std::vector<int>& code = it->second;
            if (fresh)
                for (int x : order_)
                    if (InHandler(inner, x) && nodes_[x].visible) code.push_back(x);
            if (code.empty() || InHandler(inner, n)) continue;
            for (const auto& o : flow_.nodes[code[0]].handlers) {
                if (has(n, o.target)) continue;
                if (InHandler(o.target, n)) break;  // `n` is its code
                std::vector<std::string> caught;
                for (const auto& h : handlers_[n]) {
                    if (h.types.empty()) caught.push_back("Ljava/lang/Throwable;");
                    caught.insert(caught.end(), h.types.begin(), h.types.end());
                }
                const bool shadowed =
                    CatchesAll(caught) ||
                    (!o.types.empty() && std::all_of(o.types.begin(), o.types.end(), [&](const auto& t) {
                        return std::find(caught.begin(), caught.end(), t) != caught.end();
                    }));
                if (!shadowed || !std::all_of(code.begin(), code.end(),
                                              [&](int x) { return has(x, o.target); }))
                    break;
                if (StaysIn(inner, o.target)) break;
                handlers_[n].push_back(o);
            }
        }
    }

    // Splits a block's handler list into nested `try`s. Two neighbours are
    // clauses of one `try` unless the outer one covers the inner one's code.
    void Layering() {
        Enclose();
        std::map<std::pair<int, int>, bool> nested;
        auto covers = [&](int inner, int outer) {
            auto [it, fresh] = nested.try_emplace({inner, outer}, false);
            if (fresh)
                for (int x : order_)
                    if (InHandler(inner, x) && nodes_[x].raises)
                        for (const auto& h : handlers_[x])
                            if (h.target == outer) it->second = true;
            return it->second;
        };
        // A handler that raises nothing nests as well as not: it does if what
        // comes after it in the list is an outer `try` elsewhere.
        std::vector<bool> quiet(nodes_.size(), true), outer(nodes_.size(), false);
        for (int n : order_) {
            const auto& hs = handlers_[n];
            for (int h = n; nodes_[n].raises; h = idom_[h]) {
                quiet[h] = false;
                if (h == entry_) break;
            }
            for (size_t i = 1; i < hs.size(); ++i)
                if (covers(hs[i - 1].target, hs[i].target)) outer[hs[i].target] = true;
        }
        for (int n : order_) {
            const auto& hs = handlers_[n];
            Layers& out = nodes_[n].layers;
            for (size_t i = 0; i < hs.size(); ++i) {
                bool split = i == 0;
                if (i) {
                    const int in = hs[i - 1].target, to = hs[i].target;
                    split = covers(in, to) || (quiet[in] && outer[to]);
                }
                if (split) out.emplace_back();
                out.back().push_back(hs[i].target);
            }
            std::reverse(out.begin(), out.end());
        }
    }

    // ---- laying the code out -----------------------------------------------

    // Decides which blocks are written where their predecessor jumps to them,
    // and after which block the others go.
    void Place() {
        after_.assign(nodes_.size(), {});
        inline_.assign(nodes_.size(), false);
        past_.assign(nodes_.size(), {});
        std::map<int, std::vector<int>> exits;  // loop header -> single-entry exits
        for (int n : order_) {
            // One that handles some of its own code is a loop its clauses
            // jump to.
            for (int p : pred_[n])
                for (size_t i = normal_[p]; i < succ_[p].size(); ++i)
                    if (succ_[p][i] == n && rank_[p] >= rank_[n]) apart_[n] = true;
            if (n == entry_) continue;
            int from = 0;  // forward edges
            for (int p : pred_[n])
                for (size_t i = 0; i < normal_[p]; ++i)
                    from += succ_[p][i] == n && rank_[p] < rank_[n];
            if (!from && !apart_[n]) continue;  // written in its clause
            if (handler_[n] && from) apart_[n] = true;
            int at = idom_[n], loop = kNone;
            for (int h = at;; h = idom_[h]) {
                if (InLoop(h, at) && !InLoop(h, n)) loop = h;
                if (h == entry_) break;
            }
            const bool alone = from == 1 && !apart_[n];
            if (loop != kNone && alone && Ends(n)) exits[loop].push_back(n);
            inline_[n] = alone;
            if (!alone) after_[at].push_back(n);
            if (loop != kNone && !(alone && Ends(n))) {
                if (alone) inline_[n] = false;
                else after_[at].pop_back();
                past_[loop].push_back(n);
            }
        }
        // A loop nothing follows: the code after its exit test, or its only
        // way out, reads better below it.
        for (auto& [h, list] : exits) {
            if (!past_[h].empty()) continue;
            int pick = list.size() == 1 ? list[0] : kNone;
            for (int e : list)
                if (idom_[e] == h) pick = e;
            if (pick == kNone) continue;
            inline_[pick] = false;
            past_[h].push_back(pick);
        }
    }

    bool Inlined(int from, int n) const {
        return n >= 0 && inline_[n] && rank_[n] > rank_[from];
    }
    void To(int from, int n, Seq& out) {
        if (n == kNone) throw Unstructured("runs off");
        if (Inlined(from, n)) Write(n, out);
        else out.push_back(Make(Tree::Kind::Goto, n));
    }

    struct Deeper {
        int& d;
        explicit Deeper(int& x) : d(x) {
            if (d >= 1000) throw Unstructured("size");
            ++d;
        }
        ~Deeper() { --d; }
    };
    // What comes after a statement is a turn of the loop, so the depth is the
    // nesting's. `body`: `first` heads the loop being written.
    void Write(int first, Seq& out, bool body = false) {
        Deeper deeper(depth_);
        std::vector<std::pair<int, bool>> todo{{first, false}};  // last first; marked?
        auto after = [&](const std::vector<int>& list) {
            for (size_t i = list.size(); i-- > 0;) todo.emplace_back(list[i], true);
        };
        while (!todo.empty()) {
            const auto [n, marked] = todo.back();
            todo.pop_back();
            if (++written_ > 200000) throw Unstructured("size");
            if (marked) out.push_back(Make(Tree::Kind::Mark, n));
            if (!body_[n].empty() && !body) {
                auto l = Make(Tree::Kind::Loop, n);
                l->kids.emplace_back();
                Write(n, l->kids[0], true);
                out.push_back(std::move(l));
                after(past_[n]);
                continue;
            }
            body = false;
            const Node& x = nodes_[n];
            if (x.kind == Flow::Kind::Switch) {
                after(WriteSwitch(n, out));
                continue;
            }
            after(after_[n]);
            if (x.kind == Flow::Kind::Cond) {
                auto t = Make(Tree::Kind::If, n);
                t->kids.resize(2);
                To(n, x.on_true, t->kids[0]);
                To(n, x.on_false, t->kids[1]);
                out.push_back(std::move(t));
                continue;
            }
            out.push_back(Make(Tree::Kind::Code, n));
            if (x.kind == Flow::Kind::Stmt) {
                if (Inlined(n, x.next)) todo.emplace_back(x.next, false);
                else To(n, x.next, out);
            } else if (Leaves(n)) {
                out.push_back(Make(Tree::Kind::Goto, kEnd));
            }
        }
    }

    // Cases in the order of their keys, except that a case another one runs
    // into comes right after it. Returns what is written after the switch.
    std::vector<int> WriteSwitch(int n, Seq& out) {
        const Node& x = nodes_[n];
        const std::vector<int> targets = x.Targets();
        std::vector<int> rest = after_[n];
        std::map<int, int> into;  // case -> the case it falls into
        std::set<int> taken;
        for (int y : after_[n]) {
            if (y < 0 || std::find(targets.begin(), targets.end(), y) == targets.end()) continue;
            if (apart_[y] || (y == x.fallback && y == after_[n].back())) continue;
            int by = kNone;
            bool one = true;
            for (int p : pred_[y]) {
                if (p == n || rank_[p] >= rank_[y]) continue;
                int c = p;
                while (idom_[c] != n && c != entry_) c = idom_[c];
                if (by != kNone && c != by) one = false;
                by = c;
            }
            if (!one || by == kNone || into.count(by) || by == y ||
                std::find(targets.begin(), targets.end(), by) == targets.end() ||
                (!inline_[by] && !taken.count(by)))
                continue;
            into[by] = y;
            taken.insert(y);
            rest.erase(std::find(rest.begin(), rest.end(), y));
        }
        auto s = Make(Tree::Kind::Switch, n);
        for (int first : targets) {
            if (taken.count(first)) continue;
            for (int c = first;;) {
                s->entry.push_back(c);
                s->kids.emplace_back();
                Seq& k = s->kids.back();
                if (taken.count(c)) Write(c, k);
                else To(n, c, k);
                auto it = into.find(c);
                if (it == into.end()) break;
                c = it->second;
                k.push_back(Make(Tree::Kind::Mark, c));
            }
        }
        out.push_back(Make(Tree::Kind::Code, n));  // what precedes the test
        out.push_back(std::move(s));
        return rest;
    }

    // ---- try ---------------------------------------------------------------

    struct Need {
        bool hard = false;  // some code here needs a handler
        bool any = true;    // no code here cares
        Layers layers;      // what all of it can be inside
        void Meet(const Layers& l) {
            if (any) { layers = l; any = false; return; }
            size_t i = 0;
            while (i < l.size() && i < layers.size() && l[i] == layers[i]) ++i;
            layers.resize(i);
        }
    };
    void Gather(const Tree& t, Need& need) const {
        if (t.kind == Tree::Kind::Code || t.kind == Tree::Kind::If ||
            t.kind == Tree::Kind::Switch) {
            const Node& x = nodes_[t.node];
            if (x.raises) {
                need.Meet(x.layers);
                need.hard = need.hard || x.seen;
            }
        }
        for (const auto& k : t.kids)
            for (const auto& s : k) Gather(*s, need);
    }
    // A `try` goes inside a loop its handler is part of, and beside the code its
    // handler continues at.
    bool HoldsPartOf(const Tree& t, const Layer& g) const {
        for (int h : g) {
            if (t.kind == Tree::Kind::Loop && InLoop(t.node, h)) return true;
            if (t.kind == Tree::Kind::Mark && t.node >= 0 && (t.node == h || LeadsTo(h, t.node)))
                return true;
        }
        for (const auto& k : t.kids)
            for (const auto& s : k)
                if (HoldsPartOf(*s, g)) return true;
        return false;
    }
    static bool JumpsTo(const Tree& t, int n) {
        if (t.kind == Tree::Kind::Goto && t.node == n) return true;
        for (const auto& k : t.kids)
            for (const auto& s : k)
                if (JumpsTo(*s, n)) return true;
        return false;
    }
    bool LeadsTo(int handler, int n) const {
        for (int p : pred_[n])
            if (rank_[handler] != kNone && Dominates(handler, p)) return true;
        return false;
    }

    // `s` is written inside the `try`s of `in`; adds the ones it still needs.
    void Wrap(Seq& s, const Layers& in) {
        Deeper deeper(depth_);
        if (++written_ > 200000) throw Unstructured("size");
        for (size_t i = 0; i < s.size(); ++i) {
            Tree& t = *s[i];
            Need need;
            Gather(t, need);
            if (t.kind == Tree::Kind::If || t.kind == Tree::Kind::Switch) {
                const Node& x = nodes_[t.node];
                if (x.raises && x.seen &&
                    (x.layers.size() > need.layers.size() ||
                     (x.layers.size() > in.size() && HoldsPartOf(t, x.layers[in.size()])))) {
                    if (!Detach(s, i)) throw Unstructured("test in a try");
                    --i;
                    continue;
                }
            }
            if (!need.hard || need.layers.size() <= in.size() ||
                HoldsPartOf(t, need.layers[in.size()])) {
                for (auto& k : t.kids) Wrap(k, in);
                continue;
            }
            Layers inner = in;
            inner.push_back(need.layers[in.size()]);
            const Layer& g = inner.back();
            size_t end = i + 1;
            for (size_t j = i + 1; j < s.size(); ++j) {
                const Tree& u = *s[j];
                if (u.kind == Tree::Kind::Mark) {
                    if (u.node == kEnd) break;
                    bool outside = false;
                    for (size_t k = 0; k < i; ++k) outside = outside || JumpsTo(*s[k], u.node);
                    for (int h : g) outside = outside || h == u.node || LeadsTo(h, u.node);
                    if (outside) break;
                    continue;
                }
                Need n;
                Gather(u, n);
                if (!n.any && (n.layers.size() < inner.size() ||
                               !std::equal(inner.begin(), inner.end(), n.layers.begin())))
                    break;
                if (n.hard || end == j) end = j + 1;
            }
            auto wrapped = Make(Tree::Kind::Try, kNone);
            wrapped->handlers = g;
            wrapped->kids.resize(g.size() + 1);
            for (size_t j = i; j < end; ++j) wrapped->kids[0].push_back(std::move(s[j]));
            for (size_t c = 0; c < g.size(); ++c) {
                ++uses_[g[c]];
                Seq& k = wrapped->kids[c + 1];
                if (apart_[g[c]]) {
                    k.push_back(Make(Tree::Kind::Goto, g[c]));
                    continue;
                }
                Write(g[c], k);
                Need n;
                for (const auto& x : k) Gather(*x, n);
                if (!n.any && (n.layers.size() < in.size() ||
                               !std::equal(in.begin(), in.end(), n.layers.begin())))
                    escapes_[g[c]] = true;
            }
            s.erase(s.begin() + static_cast<long>(i), s.begin() + static_cast<long>(end));
            for (size_t c = 0; c < wrapped->kids.size(); ++c)
                Wrap(wrapped->kids[c], c ? in : inner);
            s.insert(s.begin() + static_cast<long>(i), std::move(wrapped));
        }
    }

    // A test needs a `try` its branches must not be in: they move below it,
    // and it jumps to them.
    bool Detach(Seq& s, size_t at) {
        Tree& t = *s[at];
        Seq moved;
        for (size_t k = 0; k < t.kids.size(); ++k) {
            Seq& arm = t.kids[k];
            if (arm.empty() || (arm.size() == 1 && arm[0]->kind == Tree::Kind::Goto)) continue;
            const int entry = t.kind == Tree::Kind::Switch ? t.entry[k]
                              : k == 0 ? nodes_[t.node].on_true : nodes_[t.node].on_false;
            if (arm.back()->kind == Tree::Kind::Mark) arm.pop_back();
            moved.push_back(Make(Tree::Kind::Mark, entry));
            for (auto& x : arm) moved.push_back(std::move(x));
            arm.clear();
            arm.push_back(Make(Tree::Kind::Goto, entry));
        }
        if (moved.empty()) return false;
        s.insert(s.begin() + static_cast<long>(at) + 1, std::make_move_iterator(moved.begin()),
                 std::make_move_iterator(moved.end()));
        return true;
    }

    // ---- jumps -------------------------------------------------------------

    struct Frame {
        const Tree* tree;
        int again;  // what `continue` reaches
        int next;   // what `break` reaches
    };

    bool Copied(int n) const {
        if (n < 0) return false;
        const Node& x = nodes_[n];
        return x.kind == Flow::Kind::Return && !x.visible;
    }

    // `next`: what runs after the last statement of `s`.
    void Resolve(Seq& s, int next) {
        for (size_t i = 0; i < s.size(); ++i) {
            Tree& t = *s[i];
            int then = next;
            if (i + 1 < s.size()) then = s[i + 1]->kind == Tree::Kind::Mark ? s[i + 1]->node : kNone;
            where_.push_back({&s, i});
            switch (t.kind) {
                case Tree::Kind::Goto:
                    if (t.node == then) {
                        s.erase(s.begin() + static_cast<long>(i));
                        --i;
                    } else {
                        Jump(t);
                    }
                    break;
                case Tree::Kind::Loop:
                    frames_.push_back({&t, t.node, then});
                    Resolve(t.kids[0], t.node);
                    frames_.pop_back();
                    break;
                case Tree::Kind::Switch:
                    frames_.push_back({&t, kNone, then});
                    for (auto& k : t.kids)
                        Resolve(k, !k.empty() && k.back()->kind == Tree::Kind::Mark
                                       ? k.back()->node : kNone);
                    frames_.pop_back();
                    break;
                default:
                    for (auto& k : t.kids) Resolve(k, then);
            }
            where_.pop_back();
        }
    }

    void Jump(Tree& t) {
        int inner = static_cast<int>(frames_.size()) - 1;
        while (inner >= 0 && frames_[inner].tree->kind != Tree::Kind::Loop) --inner;
        auto leave = [&](int i, bool again) {
            t.target = frames_[i].tree;
            t.is_continue = again;
        };
        if (inner >= 0 && frames_[inner].again == t.node) return leave(inner, true);
        if (!frames_.empty() && frames_.back().next == t.node)
            return leave(static_cast<int>(frames_.size()) - 1, false);
        if (Copied(t.node)) { t.kind = Tree::Kind::Code; return; }
        for (int i = static_cast<int>(frames_.size()) - 1; i >= 0; --i) {
            if (frames_[i].next == t.node) return leave(i, false);
            if (frames_[i].again == t.node) return leave(i, true);
        }
        for (size_t w = where_.size(); w-- > 0;) {
            Seq& s = *where_[w].first;
            for (size_t j = where_[w].second + 1; j < s.size(); ++j)
                if (s[j]->kind == Tree::Kind::Mark && s[j]->node == t.node) {
                    if (!s[j]->from) s[j]->from = s[where_[w].second].get();
                    t.target = s[j].get();
                    return;
                }
        }
        throw Unstructured("jump");
    }

    // The labeled blocks the jumps of Resolve leave. Marks go away.
    void Label(Seq& s) {
        for (size_t m = 0; m < s.size(); ++m) {
            for (auto& k : s[m]->kids) Label(k);
            if (s[m]->kind != Tree::Kind::Mark) continue;
            if (!s[m]->from) {
                s.erase(s.begin() + static_cast<long>(m--));
                continue;
            }
            size_t at = 0;
            while (at < m && !Holds(*s[at], s[m]->from)) ++at;
            // The mark becomes the block, so that the jumps to it stay valid.
            auto block = std::move(s[m]);
            block->kind = Tree::Kind::Block;
            block->kids.emplace_back();
            for (size_t j = at; j < m; ++j) block->kids[0].push_back(std::move(s[j]));
            s.erase(s.begin() + static_cast<long>(at), s.begin() + static_cast<long>(m) + 1);
            s.insert(s.begin() + static_cast<long>(at), std::move(block));
            m = at;
        }
    }
    static bool Holds(const Tree& t, const Tree* x) {
        if (&t == x) return true;
        if (t.kind == Tree::Kind::Block)
            for (const auto& k : t.kids[0])
                if (Holds(*k, x)) return true;
        return false;
    }

    // ---- shape -------------------------------------------------------------

    static bool OnlyJump(const Seq& s) { return s.size() == 1 && s[0]->kind == Tree::Kind::Goto; }
    static bool Leaves(const Seq& s, const Tree& loop) {
        return OnlyJump(s) && s[0]->target == &loop && !s[0]->is_continue;
    }
    static bool Continues(const Seq& s, const Tree& loop) {
        for (const auto& t : s) {
            if (t->kind == Tree::Kind::Goto && t->is_continue && t->target == &loop) return true;
            for (const auto& k : t->kids)
                if (Continues(k, loop)) return true;
        }
        return false;
    }

    void Tidy(Seq& s) {
        for (size_t i = 0; i < s.size(); ++i) {
            Tree& t = *s[i];
            for (auto& k : t.kids) Tidy(k);
            if (t.kind == Tree::Kind::If) {
                if ((t.kids[0].empty() && !t.kids[1].empty()) ||
                    (OnlyJump(t.kids[1]) && !OnlyJump(t.kids[0]))) {
                    std::swap(t.kids[0], t.kids[1]);
                    t.negated = !t.negated;
                }
                if (OnlyJump(t.kids[0]) && !t.kids[1].empty()) {
                    Seq rest = std::move(t.kids[1]);
                    t.kids[1].clear();
                    s.insert(s.begin() + static_cast<long>(i) + 1,
                             std::make_move_iterator(rest.begin()),
                             std::make_move_iterator(rest.end()));
                    // Already tidy, but walking them again changes nothing.
                }
            }
            if (t.kind == Tree::Kind::Loop) TidyLoop(t);
        }
    }

    void TidyLoop(Tree& l) {
        Seq& body = l.kids[0];
        if (l.loop != Region::LoopKind::Endless || body.empty()) return;
        auto exits = [&](const Tree& t) {
            return t.kind == Tree::Kind::If && t.kids[1].empty() && Leaves(t.kids[0], l);
        };
        size_t at = 0;
        if (exits(*body.front())) l.loop = Region::LoopKind::Pretest;
        else if (exits(*body.back()) && !Continues(body, l)) {
            l.loop = Region::LoopKind::Posttest;
            at = body.size() - 1;
        } else {
            return;
        }
        // Loop::entry holds the block whose test it is.
        l.entry = {body[at]->node};
        l.negated = !body[at]->negated;
        body.erase(body.begin() + static_cast<long>(at));
    }

    // ---- to Regions --------------------------------------------------------

    std::unique_ptr<Test> MakeTest(const Cond& c, bool negate) const {
        if (!c.right && c.left) return MakeTest(*c.left, !negate);
        auto t = std::make_unique<Test>();
        if (c.right) {
            t->isand = c.isand != negate;
            t->left = MakeTest(*c.left, negate);
            t->right = MakeTest(*c.right, negate);
            return t;
        }
        const Flow::Node& f = flow_.nodes[c.leaf];
        t->origin = static_cast<const CondBlock*>(f.block);
        // DAD's walk may have turned the block's own test round.
        const bool turn = negate != (TestOp(f.test.get()) != f.op);
        if (auto* e = dynamic_cast<ConditionalExpression*>(f.test.get())) {
            auto copy = std::make_shared<ConditionalExpression>(*e);
            if (turn) copy->Neg();
            t->leaf = copy;
        } else if (auto* z = dynamic_cast<ConditionalZExpression*>(f.test.get())) {
            auto copy = std::make_shared<ConditionalZExpression>(*z);
            if (turn) copy->Neg();
            t->leaf = copy;
        } else {
            throw Unstructured("test");
        }
        return t;
    }

    void Convert(const Seq& s, Region& out) {
        for (const auto& t : s) Convert(*t, out);
    }

    void Convert(const Tree& t, Region& out) {
        auto child = [&](Region* r, const Seq& s) { Convert(s, *r->Add(Region::Kind::Seq)); };
        switch (t.kind) {
            case Tree::Kind::Mark: return;
            case Tree::Kind::Code: {
                const Flow::Node& f = flow_.nodes[t.node];
                std::vector<IRFormPtr> ins;
                for (const auto& x : f.ins)
                    if (!dynamic_cast<const MoveExceptionExpression*>(x.get())) ins.push_back(x);
                if (ins.empty() || (Leaves(t.node) && Written(ins).empty())) return;
                Region* r = out.Add(Region::Kind::Stmts);
                r->node = f.block;
                r->ins = std::move(ins);
                r->tail = Leaves(t.node);
                return;
            }
            case Tree::Kind::Goto: {
                Region* r = out.Add(Region::Kind::Jump);
                jumps_.push_back({r, &t, Bare(t)});
                return;
            }
            case Tree::Kind::If: {
                Region* r = out.Add(Region::Kind::If);
                r->node = flow_.nodes[t.node].block;
                r->test = MakeTest(*nodes_[t.node].cond, t.negated);
                child(r, t.kids[0]);
                if (!t.kids[1].empty()) child(r, t.kids[1]);
                break;
            }
            case Tree::Kind::Block:
            case Tree::Kind::Loop: {
                const bool loop = t.kind == Tree::Kind::Loop;
                Region* r = out.Add(loop ? Region::Kind::Loop : Region::Kind::Block);
                r->loop = t.loop;
                if (!t.entry.empty()) r->test = MakeTest(*nodes_[t.entry[0]].cond, t.negated);
                made_[&t] = r;
                Scope(t, loop, [&] { child(r, t.kids[0]); });
                break;
            }
            case Tree::Kind::Switch: {
                Region* r = out.Add(Region::Kind::Switch);
                const Flow::Node& f = flow_.nodes[t.node];
                r->node = f.block;
                r->ins = {f.test};
                made_[&t] = r;
                Scope(t, true, [&] {
                    for (size_t i = 0; i < t.kids.size(); ++i) {
                        Region::Case c;
                        for (const auto& [keys, to] : nodes_[t.node].cases)
                            if (to == t.entry[i])
                                c.keys.insert(c.keys.end(), keys.begin(), keys.end());
                        c.is_default = nodes_[t.node].fallback == t.entry[i];
                        r->cases.push_back(std::move(c));
                        child(r, t.kids[i]);
                    }
                });
                break;
            }
            case Tree::Kind::Try: {
                Region* r = out.Add(Region::Kind::Try);
                child(r, t.kids[0]);
                for (size_t i = 0; i < t.handlers.size(); ++i) {
                    r->own.push_back(Clause(t.handlers[i]));
                    r->catches.push_back(r->own.back().get());
                    child(r, t.kids[i + 1]);
                }
                break;
            }
        }
    }

    template <class F>
    void Scope(const Tree& t, bool breakable, F&& body) {
        if (breakable) scopes_.push_back(&t);
        body();
        if (breakable) scopes_.pop_back();
    }

    // Whether an unlabeled `break` / `continue` here means `t`'s target.
    bool Bare(const Tree& t) const {
        for (size_t i = scopes_.size(); i-- > 0;) {
            if (t.is_continue && scopes_[i]->kind != Tree::Kind::Loop) continue;
            return scopes_[i] == t.target;
        }
        return false;
    }

    std::shared_ptr<CatchBlock> Clause(int h) const {
        BasicBlock* b = flow_.nodes[h].block;
        StatementBlock shell(b->name, {});
        shell.catch_type = b->catch_type;
        shell.catch_alternatives = b->catch_alternatives;
        auto c = std::make_shared<CatchBlock>(shell);
        c->catch_start = b;
        for (const auto& x : flow_.nodes[h].ins)
            if (auto m = std::dynamic_pointer_cast<MoveExceptionExpression>(x)) c->exception_ins = m;
        return c;
    }

    // ---- names -------------------------------------------------------------

    // What `r` names and no clause in it binds.
    const Names& All(const Region& r) {
        auto it = names_.find(&r);
        if (it != names_.end()) return it->second;
        Names n = Head(r);
        for (size_t i = 0; i < r.kids.size(); ++i) {
            const Variable* bound = BoundBy(r, i);
            for (const auto& [name, v] : All(*r.kids[i]))
                if (!bound || bound->name != name) n.emplace(name, v);
        }
        return names_[&r] = std::move(n);
    }

    // Whether the first statement naming `name` in `r` is one that declares it.
    static bool Defines(const Region& r, const std::string& name) {
        if (r.kind != Region::Kind::Stmts) return false;
        for (const auto& x : r.ins) {
            std::vector<Variable*> vars;
            Collect(x.get(), vars);
            Names n;
            Add(n, vars);
            if (!n.count(name)) continue;
            if (!Writes(*x, name)) return false;
            std::vector<Variable*> used;
            Reads(x.get(), used);
            return std::none_of(used.begin(), used.end(),
                                [&](Variable* u) { return u->name == name; });
        }
        return false;
    }

    // How often `r` names each variable; `inside`: under a clause binding it.
    void Uses(const Region& r, std::map<std::string, int>& all,
              std::map<std::string, int>& inside,
              std::map<std::string, std::string>& bound) {
        for (const auto& [name, _] : Head(r)) {
            ++all[name];
            if (bound.count(name)) ++inside[name];
        }
        for (size_t i = 0; i < r.kids.size(); ++i) {
            const Variable* v = BoundBy(r, i);
            // A multi-catch parameter is final: no inner clause can write to it.
            const std::string type = !v || r.own[i - 1]->catch_alternatives.size() > 1
                                         ? ""
                                         : r.own[i - 1]->exception_ins->get_type();
            const auto [at, fresh] =
                v ? bound.emplace(v->name, type) : std::make_pair(bound.end(), false);
            // The outer clause's own type may not hold what an inner one catches.
            if (v && (dynamic_cast<const Param*>(v) ||
                      (!fresh && (type.empty() || at->second != type))))
                shared_.insert(v->name);
            Uses(*r.kids[i], all, inside, bound);
            if (fresh) bound.erase(v->name);
        }
    }

    // A clause whose variable is also read or written elsewhere binds one of
    // its own and hands it over, if anything reads it.
    void BindExceptions(Region& root) {
        std::map<std::string, int> all, inside;
        std::map<std::string, std::string> within;
        Uses(root, all, inside, within);
        for (const auto& [name, n] : all)
            if (inside[name] != n) shared_.insert(name);
        std::set<std::string> bound;
        Rebind(root, bound);
    }
    void Rebind(Region& r, std::set<std::string>& bound) {
        for (size_t i = 0; i < r.kids.size(); ++i) {
            Variable* v = BoundBy(r, i);
            const bool fresh = v && !shared_.count(v->name) && bound.insert(v->name).second;
            if (v && !fresh) {
                CatchBlock& c = *r.own[i - 1];
                const bool read = ReadAfter(*c.exception_ins, *v);
                const IRFormPtr var = c.exception_ins->var_map.begin()->second;
                auto own = std::make_shared<Variable>(v->v());
                own->name = v->name + "_e" + (hands_ ? std::to_string(hands_) : "");
                ++hands_;
                c.exception_ins =
                    std::make_shared<MoveExceptionExpression>(own, c.exception_ins->get_type());
                if (!read) { Rebind(*r.kids[i], bound); continue; }
                auto hand = std::make_unique<Region>(Region::Kind::Stmts);
                const std::string type = var->get_type();  // an assignment's constructor sets it
                hand->ins.push_back(std::make_shared<AssignExpression>(var, own));
                var->set_type(type);
                r.kids[i]->kids.insert(r.kids[i]->kids.begin(), std::move(hand));
            }
            Rebind(*r.kids[i], bound);
            if (fresh) bound.erase(v->name);
        }
    }

    // Whether what the clause entry `move` writes to `v` can be read.
    bool ReadAfter(const IRForm& move, const Variable& v) const {
        for (size_t n = 0; n < flow_.nodes.size(); ++n)
            for (const auto& i : flow_.nodes[n].ins)
                if (i.get() == &move) return LiveAt(static_cast<int>(n), v.Vid(), &move);
        return true;
    }

    // By id: Reads() leaves parameters out.
    static bool ReadsVar(const IRForm& x, const std::string& var) {
        const auto used = x.get_used_vars();
        return std::find(used.begin(), used.end(), var) != used.end();
    }

    // Whether the value of `var` that `own`, the first instruction of `n`,
    // writes can be read there or later.
    bool LiveAt(int n, const std::string& var, const IRForm* own) const {
        std::vector<bool> seen(nodes_.size(), false);
        std::vector<int> work{n};
        while (!work.empty()) {
            const int x = work.back();
            work.pop_back();
            if (x < 0 || seen[x]) continue;
            seen[x] = true;
            const Flow::Node& f = flow_.nodes[x];
            bool killed = false;
            for (const auto& i : f.ins) {
                if (i.get() == own) continue;
                const bool move = dynamic_cast<const MoveExceptionExpression*>(i.get());
                if (!move && ReadsVar(*i, var)) return true;
                if (i->GetLhsId() == var) {
                    killed = true;
                    break;
                }
            }
            for (const auto& h : f.handlers) work.push_back(h.target);
            if (killed) continue;
            if (f.test && ReadsVar(*f.test, var)) return true;
            work.insert(work.end(), {f.next, f.on_true, f.on_false, f.fallback});
            for (const auto& c : f.cases) work.push_back(c.second);
        }
        return false;
    }
    // Declares each variable in the innermost sequence that holds all its uses.
    void Declare(Region& root) {
        for (const auto& [name, var] : Names(All(root))) DeclareIn(root, name, var);
    }
    void DeclareIn(Region& seq, const std::string& name, Variable* var) {
        size_t first = seq.kids.size();
        int count = 0;
        for (size_t i = seq.kids.size(); i-- > 0;)
            if (All(*seq.kids[i]).count(name)) { first = i; ++count; }
        if (!count) return;
        Region& k = *seq.kids[first];
        if (Defines(k, name)) return;
        if (count == 1 && !Head(k).count(name)) {
            Region* only = nullptr;
            int in = 0;
            for (const auto& kid : k.kids)
                if (All(*kid).count(name)) { ++in; only = kid.get(); }
            if (k.kind == Region::Kind::Seq || in == 1)
                return DeclareIn(k.kind == Region::Kind::Seq ? k : *only, name, var);
        }
        auto d = std::make_unique<Region>(Region::Kind::Decl);
        d->var = var;
        seq.kids.insert(seq.kids.begin() + static_cast<long>(first), std::move(d));
    }

    struct Placed { Region* region; const Tree* tree; bool bare; };

    // Names the jumps once every loop and block has its Region.
    void NameJumps() {
        std::map<std::string, int> count;
        for (auto& [r, t, bare] : jumps_) {
            r->is_continue = t->is_continue;
            Region* to = made_.at(t->target);
            r->target = to;
            r->text = t->is_continue ? "continue" : "break";
            if (bare) continue;
            if (to->label.empty()) {
                const std::string kind = to->kind == Region::Kind::Block    ? "block"
                                         : to->kind == Region::Kind::Switch ? "switch"
                                                                            : "loop";
                to->label = kind + std::to_string(count[kind]++);
            }
            r->text += " " + to->label;
        }
    }

    const Flow& flow_;
    std::vector<Node> nodes_;
    int entry_ = kNone;
    bool isand_ = false;
    std::vector<bool> handler_, apart_, inline_, escapes_, entered_;
    std::vector<std::vector<Flow::Handler>> handlers_;
    std::vector<std::vector<int>> succ_, pred_;
    std::vector<size_t> normal_;  // how many of succ_ are not handlers
    std::vector<int> order_, rank_, idom_, first_, last_, uses_;
    std::vector<std::vector<bool>> body_;  // by loop header
    std::vector<std::vector<int>> after_, past_;
    int written_ = 0, depth_ = 0;
    std::vector<Frame> frames_;
    std::vector<std::pair<Seq*, size_t>> where_;
    std::vector<const Tree*> scopes_;
    std::vector<Placed> jumps_;
    std::map<const Tree*, Region*> made_;
    std::map<const Region*, Names> names_;
    std::set<std::string> shared_;         // see BindExceptions
    int hands_ = 0;
};

}  // namespace

std::string CheckScopes(const Region& root) { return ScopeChecker().Run(root); }

std::unique_ptr<Region> Restructure(const Flow& flow, std::string* why) {
    try {
        return Builder(flow).Run();
    } catch (const Unstructured& e) {
        if (why) *why = e.what();
        return nullptr;
    }
}

}  // namespace dexkit::dad
