#include "reference_types.h"
#include "util.h"

#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <unordered_set>
#include <utility>

namespace dexkit::dad {
namespace {

const std::string kObject = "Ljava/lang/Object;";
const std::string kThrowable = "Ljava/lang/Throwable;";

using Types = std::set<std::string>;

bool IsRef(std::string_view t) {
    return !t.empty() && (t.front() == 'L' || t.front() == '[');
}

// What is known of a method's classes, walked once per class.
class Hierarchy {
public:
    explicit Hierarchy(const DirectSupertypesFn& fn) : fn_(fn) {}

    // `t` is caught by a handler, so it is a Throwable whether or not its
    // class is known.
    void Caught(const std::string& t) { caught_.insert(t); }

    bool Is(const std::string& sub, const std::string& super) {
        return Relate(sub, super) == Relation::Yes;
    }
    // Known not to be, rather than not known to be.
    bool IsNot(const std::string& sub, const std::string& super) {
        return Relate(sub, super) == Relation::No;
    }

    // `t` and the types that are its superclass, that one's superclass, … as
    // far as it is known and no further than `kMaxClasses`. For an array, those
    // of its elements, then the arrays of fewer dimensions they fit.
    std::vector<std::string> Classes(const std::string& t) {
        const size_t dims = t.find_first_not_of('[');
        std::string cls = t.substr(dims);
        std::vector<std::string> out{t};
        while (cls != kObject && cls.front() == 'L' && out.size() < kMaxClasses) {
            const auto& supers = Supers(cls);
            if (!supers || supers->empty()) break;
            cls = supers->front();
            out.push_back(t.substr(0, dims) + cls);
        }
        for (size_t d = dims; d-- > 0 && out.size() < kMaxClasses;)
            out.push_back(t.substr(0, d) + kObject);
        return out;
    }

private:
    enum class Relation { No, Unknown, Yes };
    struct Closure {
        Types all;             // the class itself and every known supertype
        bool complete = true;  // no class on the way was unknown
    };
    static constexpr size_t kMaxClasses = 64;
    // Supertypes one method's closures may follow together, each time they name
    // one; past it a class is unknown. Many types may share one long list, or
    // one long chain.
    static constexpr size_t kMaxFollowed = 50000;

    const std::optional<std::vector<std::string>>& Supers(const std::string& cls) {
        auto [it, added] = supers_.try_emplace(cls);
        if (added && fn_ && followed_ <= kMaxFollowed) it->second = fn_(cls);
        return it->second;
    }

    Relation Relate(std::string_view sub, std::string_view super) {
        while (sub.front() == '[' && super.front() == '[') {
            sub.remove_prefix(1);
            super.remove_prefix(1);
        }
        if (sub == super) return Relation::Yes;
        if (!IsRef(sub) || !IsRef(super)) return Relation::No;
        if (super == kObject) return Relation::Yes;
        if (super.front() == '[') return Relation::No;
        if (sub.front() == '[')
            return super == "Ljava/lang/Cloneable;" || super == "Ljava/io/Serializable;"
                       ? Relation::Yes : Relation::No;
        const Closure& c = Of(std::string(sub));
        if (c.all.count(std::string(super))) return Relation::Yes;
        // what `super` extends or implements does not extend it back
        if (c.complete || Of(std::string(super)).all.count(std::string(sub)))
            return Relation::No;
        return Relation::Unknown;
    }

    const Closure& Of(const std::string& t) {
        auto it = closures_.find(t);
        if (it != closures_.end()) return it->second;
        Closure c;
        c.all = {t, kObject};
        std::deque<std::string> todo{t};
        while (!todo.empty()) {
            const std::string cur = std::move(todo.front());
            todo.pop_front();
            if (cur == kObject) continue;
            const auto& supers = Supers(cur);
            followed_ += 1 + (supers ? supers->size() : 0);
            if (!supers || followed_ > kMaxFollowed) {
                c.complete = false;
                if (caught_.count(cur) && c.all.insert(kThrowable).second)
                    todo.push_back(kThrowable);
                continue;
            }
            for (const auto& s : *supers)
                if (c.all.insert(s).second) todo.push_back(s);
        }
        return closures_.emplace(t, std::move(c)).first->second;
    }

    const DirectSupertypesFn& fn_;
    Types caught_;
    size_t followed_ = 0;
    std::map<std::string, std::optional<std::vector<std::string>>> supers_;
    std::map<std::string, Closure> closures_;
};

// Past this many a set is the one class they share: the fixpoint stays small on
// a crafted body.
constexpr size_t kMaxTypes = 16;
// Stands for the types a use takes past that many. No class is one.
const std::string kMoreTypes = "L;";

// What reaches a definition: nothing yet, or only null (`types` empty); one of
// `types`; or something that is not a reference.
struct Value {
    bool refused = false;
    // `types` is one class that stands for more than `kMaxTypes`. It only ever
    // moves up its superclasses, which ends the fixpoint.
    bool folded = false;
    Types types;

    bool operator==(const Value& o) const {
        return refused == o.refused && folded == o.folded && types == o.types;
    }
    void Join(const Value& o, Hierarchy& h) {
        if (refused) return;
        if (o.refused) {
            refused = true;
            types.clear();
            return;
        }
        types.insert(o.types.begin(), o.types.end());
        folded = folded || o.folded;
        if (types.count(kObject)) types = {kObject};
        if (types.size() <= (folded ? 1 : kMaxTypes)) return;
        folded = true;
        for (const auto& c : h.Classes(*types.begin()))
            if (std::all_of(types.begin(), types.end(),
                            [&](const std::string& t) { return h.Is(t, c); })) {
                types = {c};
                return;
            }
        types = {kObject};
    }
};

const MoveExpression* AsCopy(const IRForm* in) {
    const auto* mv = dynamic_cast<const MoveExpression*>(in);
    if (!mv || dynamic_cast<const MoveResultExpression*>(in) ||
        mv->move_kind() != MoveKind::Object)
        return nullptr;
    return mv;
}

// `visit(vid, type)` for each operand of `f` (one instruction or its rhs) at a
// position that takes a reference of a declared type.
template <class Visit, class ArrayType>
void VisitTypedPositions(const IRForm* f, const std::string& ret_type,
                         const ArrayType& array_type, const Visit& visit) {
    if (auto* inv = dynamic_cast<const InvokeInstruction*>(f)) {
        if (!inv->base().empty()) visit(inv->base(), inv->triple()[0]);
        const auto& a = inv->args();
        const auto& pt = inv->ptype();
        if (a.size() == pt.size())
            for (size_t i = 0; i < a.size(); ++i) visit(a[i], pt[i]);
    } else if (auto* ie = dynamic_cast<const InstanceExpression*>(f)) {
        visit(ie->arg_id(), ie->clsdesc());
    } else if (auto* ii = dynamic_cast<const InstanceInstruction*>(f)) {
        visit(ii->lhs_id(), ii->clsdesc());
        visit(ii->rhs_id(), ii->atype());
    } else if (auto* si = dynamic_cast<const StaticInstruction*>(f)) {
        visit(si->rhs_id(), si->ftype());
    } else if (auto* ret = dynamic_cast<const ReturnInstruction*>(f)) {
        if (ret->arg()) visit(*ret->arg(), ret_type);
    } else if (auto* as = dynamic_cast<const ArrayStoreInstruction*>(f)) {
        const std::string kind = as->get_type();
        if (kind == "O") {
            visit(as->array_id(), "[" + kObject);
            const std::string at = array_type(as->array_id());
            if (at.size() > 1) visit(as->rhs_id(), at.substr(1));
        } else if (kind == "Z" || kind == "B" || kind == "C" || kind == "S") {
            visit(as->array_id(), "[" + kind);
        }
    } else if (auto* al = dynamic_cast<const ArrayLoadExpression*>(f)) {
        const std::string& kind = al->type;
        if (kind == "O") visit(al->array_id(), "[" + kObject);
        else if (kind == "Z" || kind == "B" || kind == "C" || kind == "S")
            visit(al->array_id(), "[" + kind);
    } else if (auto* fa = dynamic_cast<const FilledArrayExpression*>(f)) {
        if (fa->type.size() > 1)
            for (const auto& a : fa->args()) visit(a, fa->type.substr(1));
    }
}

// Every instruction, by location.
std::vector<std::pair<int, IRFormPtr>> InstructionsInOrder(const Graph& graph) {
    std::vector<std::pair<int, IRFormPtr>> all(graph.loc_to_ins.begin(),
                                               graph.loc_to_ins.end());
    std::sort(all.begin(), all.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return all;
}

Value OfType(const std::string& t) {
    Value v;
    v.refused = !IsRef(t);
    if (IsRef(t)) v.types = {t};
    return v;
}

// The value the parameter `vid` arrives with, `this` when it is not declared.
Value Incoming(const std::string& vid, const std::string& cls_name,
               const std::unordered_map<std::string, std::string>& declared_params) {
    auto dp = declared_params.find(vid);
    return OfType(dp != declared_params.end() ? dp->second : cls_name);
}

struct Produced {
    std::map<std::string, std::vector<int>> defs_of;
    std::unordered_map<int, Value> value;  // by the location of the definition
};

// What each definition produces: the least fixpoint over the copies and the
// array elements, whose value is that of another definition.
Produced ProducedValues(
    const std::vector<std::pair<int, IRFormPtr>>& all, const ChainMap& ud,
    const std::string& cls_name,
    const std::unordered_map<std::string, std::string>& declared_params,
    Hierarchy& h) {
    Produced out;
    auto& [defs_of, value] = out;
    struct Source {
        std::vector<int> defs;
        Value incoming;        // a parameter's, or `this`
        bool element = false;  // the value is an element of the source
    };
    std::map<int, Source> sources;
    std::unordered_map<int, std::vector<int>> dependents;
    for (const auto& [loc, in] : all) {
        if (!in || !in->GetLhsId()) continue;
        defs_of[*in->GetLhsId()].push_back(loc);
        Value& v = value[loc];
        auto rhs = in->get_rhs();
        const IRForm* r = rhs.empty() ? nullptr : rhs[0].get();
        const auto* copy = AsCopy(in.get());
        const auto* load = dynamic_cast<const ArrayLoadExpression*>(r);
        if (const auto* me =
                dynamic_cast<const MoveExceptionExpression*>(in.get())) {
            const std::string t = me->get_type();
            v.refused = !IsRef(t);
            if (IsRef(t)) {
                v.types = {t};
                h.Caught(t);
            }
        } else if (copy || (load && load->type == "O")) {
            const std::string& src = copy ? copy->rhs_id() : load->array_id();
            auto it = ud.find(VarLocKey{src, loc});
            if (it == ud.end() || it->second.empty()) {
                v.refused = true;
                continue;
            }
            Source s;
            s.element = !copy;
            for (int d : it->second) {
                if (d >= 0) {
                    s.defs.push_back(d);
                    dependents[d].push_back(loc);
                    continue;
                }
                s.incoming.Join(Incoming(src, cls_name, declared_params), h);
            }
            sources.emplace(loc, std::move(s));
        } else if (dynamic_cast<const MoveExpression*>(in.get()) &&
                   !dynamic_cast<const MoveResultExpression*>(in.get())) {
            // A copy of a primitive. Its source's type is that of the register,
            // which other values share.
            v.refused = true;
        } else if (const auto* c = dynamic_cast<const Constant*>(r);
                   c && !IsRef(c->get_type())) {
            v.refused = c->get_int_value() != 0;
        } else {
            v = OfType(r ? r->get_type() : std::string());
        }
    }
    std::deque<int> work;
    std::set<int> queued;
    for (const auto& [loc, _] : sources) {
        work.push_back(loc);
        queued.insert(loc);
    }
    while (!work.empty()) {
        const int loc = work.front();
        work.pop_front();
        queued.erase(loc);
        const Source& s = sources.at(loc);
        Value nv = s.incoming;
        for (int d : s.defs) {
            auto it = value.find(d);
            nv.Join(it == value.end() ? Value{true, false, {}} : it->second, h);
        }
        if (s.element && !nv.refused) {
            Value elems;
            for (const auto& t : nv.types) {
                Value e;
                if (t.front() != '[') e.types = {kObject};
                else if (IsRef(std::string_view(t).substr(1))) e.types = {t.substr(1)};
                else e.refused = true;
                elems.Join(e, h);
            }
            elems.folded = elems.folded || nv.folded;
            nv = std::move(elems);
        }
        Value& cur = value[loc];
        nv.Join(cur, h);
        if (nv == cur) continue;
        cur = std::move(nv);
        for (int dep : dependents[loc])
            if (queued.insert(dep).second) work.push_back(dep);
    }
    return out;
}

// No value is both, so `(b) a` and `a instanceof b` do not compile. Known only of
// arrays and of the final classes below: a class that is not final may have a
// subclass that implements `b`, and `Hierarchy` does not say what is an interface.
bool Unrelated(Hierarchy& h, std::string a, std::string b) {
    while (IsRef(a) && IsRef(b) && a.front() == '[' && b.front() == '[') {
        a.erase(0, 1);
        b.erase(0, 1);
    }
    auto closed = [](const std::string& t) {
        static const Types kFinal{
            "Ljava/lang/String;", "Ljava/lang/Integer;", "Ljava/lang/Long;",
            "Ljava/lang/Short;", "Ljava/lang/Byte;", "Ljava/lang/Character;",
            "Ljava/lang/Boolean;", "Ljava/lang/Float;", "Ljava/lang/Double;",
            "Ljava/lang/Class;"};
        return t.front() != 'L' || kFinal.count(t) != 0;
    };
    return (closed(a) || closed(b)) && h.IsNot(a, b) && h.IsNot(b, a);
}

// The value `vid` holds at `loc`.
Value Reaching(const std::string& vid, int loc, const ChainMap& ud,
               const std::unordered_map<int, Value>& value, const std::string& cls_name,
               const std::unordered_map<std::string, std::string>& declared_params,
               Hierarchy& h) {
    Value v;
    auto it = ud.find(VarLocKey{vid, loc});
    if (it == ud.end()) return v;
    for (int d : it->second) {
        auto def = value.find(d);
        v.Join(d < 0                 ? Incoming(vid, cls_name, declared_params)
               : def == value.end() ? Value{true, false, {}}
                                     : def->second, h);
    }
    return v;
}

}  // namespace

void RecordNumberArrays(
    Graph& graph, const ChainMap& ud, const std::string& cls_name,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes) {
    const auto all = InstructionsInOrder(graph);
    std::vector<std::pair<int, IRFormPtr>> loads;
    for (const auto& [loc, in] : all)
        for (const auto& r : in ? in->get_rhs() : std::vector<IRFormPtr>{})
            if (auto* al = dynamic_cast<ArrayLoadExpression*>(r.get()); al && al->type != "O")
                loads.emplace_back(loc, r);
    if (loads.empty()) return;
    Hierarchy h(supertypes);
    const auto [_, value] = ProducedValues(all, ud, cls_name, declared_params, h);
    for (const auto& [loc, r] : loads) {
        auto* al = static_cast<ArrayLoadExpression*>(r.get());
        const Value v =
            Reaching(al->array_id(), loc, ud, value, cls_name, declared_params, h);
        if (v.types.size() != 1) continue;
        const std::string& t = *v.types.begin();
        if (t.size() == 2 && t.front() == '[') al->set_array_use(t);
    }
}

bool MaterializeReferenceParams(
    Graph& graph, std::unordered_map<int, IRFormPtr>& lvars, const ChainMap& ud,
    const std::string& cls_name, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes) {
    std::map<int, std::string> params;
    const auto all = InstructionsInOrder(graph);
    std::set<std::string> written;
    for (const auto& [_, in] : all)
        if (in && in->GetLhsId()) written.insert(*in->GetLhsId());
    for (const auto& [reg, f] : lvars) {
        const auto dp = declared_params.find("v" + std::to_string(reg));
        if (dp != declared_params.end() && IsRef(dp->second) && dp->second != kObject &&
            written.count(dp->first) && dynamic_cast<Param*>(f.get()))
            params[reg] = dp->first;
    }
    if (params.empty()) return false;
    Hierarchy h(supertypes);
    // Those used as something the declared type is not: only the value written is.
    std::set<std::string> narrower;
    const auto use = [&](const std::string& vid, const std::string& t) {
        const auto dp = declared_params.find(vid);
        if (written.count(vid) && dp != declared_params.end() && IsRef(t) &&
            h.IsNot(dp->second, t))
            narrower.insert(vid);
    };
    const auto no_array = [](const std::string&) { return std::string(); };
    for (const auto& [_, in] : all) {
        if (!in) continue;
        VisitTypedPositions(in.get(), ret_type, no_array, use);
        for (const auto& r : in->get_rhs())
            if (r) VisitTypedPositions(r.get(), ret_type, no_array, use);
    }
    const auto [defs_of, value] = ProducedValues(all, ud, cls_name, declared_params, h);
    std::vector<std::pair<int, std::string>> wide;
    for (const auto& [reg, vid] : params) {
        const std::string& declared = declared_params.at(vid);
        const auto& defs = defs_of.at(vid);
        // The class a folded set shares says nothing of its members.
        if (narrower.count(vid) ||
            std::any_of(defs.begin(), defs.end(), [&](int loc) {
                const Value& v = value.at(loc);
                return !v.folded &&
                       std::any_of(v.types.begin(), v.types.end(),
                                   [&](const std::string& t) { return h.IsNot(t, declared); });
            }))
            wide.emplace_back(reg, kObject);
    }
    MaterializeParams(graph, lvars, wide);
    return !wide.empty();
}

void JoinReferenceTypes(
    Graph& graph, const std::unordered_map<int, IRFormPtr>& lvars,
    const ChainMap& ud, const std::string& cls_name, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes) {
    Hierarchy h(supertypes);
    const auto all = InstructionsInOrder(graph);
    const auto [defs_of, value] = ProducedValues(all, ud, cls_name, declared_params, h);

    std::map<std::string, Variable*> vars;
    for (const auto& [_, f] : lvars)
        if (auto* v = dynamic_cast<Variable*>(f.get())) vars[v->Vid()] = v;

    std::map<std::string, Value> produced;
    for (const auto& [vid, locs] : defs_of)
        for (int loc : locs) produced[vid].Join(value.at(loc), h);

    // The type each use takes. A copy's destination takes what its own uses
    // take, so a value is declared once for the whole chain of copies.
    std::map<std::string, Types> required;
    std::map<std::string, std::vector<std::string>> copied_from;
    std::deque<std::string> todo;
    std::set<std::string> refs;  // read where only a reference may be
    auto require = [&](const std::string& vid, const std::string& t) {
        if (vid.empty() || !IsRef(t)) return;
        refs.insert(vid);
        if (t == kObject) return;
        Types& r = required[vid];
        if (r.size() <= kMaxTypes && r.insert(r.size() < kMaxTypes ? t : kMoreTypes).second)
            todo.push_back(vid);
    };
    auto array_type = [&](const std::string& vid) -> std::string {
        auto p = produced.find(vid);
        if (p == produced.end()) {
            auto dp = declared_params.find(vid);
            return dp == declared_params.end() ? std::string() : dp->second;
        }
        return p->second.types.size() == 1 && p->second.types.begin()->front() == '['
                   ? *p->second.types.begin() : std::string();
    };
    for (const auto& [loc, in] : all) {
        if (!in) continue;
        VisitTypedPositions(in.get(), ret_type, array_type, require);
        for (const auto& r : in->get_rhs())
            if (r) VisitTypedPositions(r.get(), ret_type, array_type, require);
        if (const auto* mv = AsCopy(in.get())) {
            copied_from[mv->lhs_id()].push_back(mv->rhs_id());
            refs.insert(mv->rhs_id());
            auto dp = declared_params.find(mv->lhs_id());
            if (dp != declared_params.end()) require(mv->rhs_id(), dp->second);
        }
    }
    while (!todo.empty()) {
        const std::string vid = std::move(todo.front());
        todo.pop_front();
        auto it = copied_from.find(vid);
        if (it == copied_from.end()) continue;
        const Types mine = required[vid];
        for (const auto& src : it->second)
            for (const auto& t : mine) require(src, t);
    }

    // Those only null reaches: decided last, as any type their uses take is right.
    std::set<std::string> nulls;
    for (const auto& [vid, val] : produced) {
        auto vit = vars.find(vid);
        if (vit == vars.end() || val.refused || dynamic_cast<Param*>(vit->second))
            continue;
        Variable* var = vit->second;
        const std::string cur = var->get_type();
        const Types& req = required[vid];
        auto accepted = [&](const std::string& t) {
            return std::all_of(req.begin(), req.end(),
                               [&](const std::string& r) { return h.Is(t, r); });
        };
        if (val.types.empty()) {
            // A plain 0 may be a number.
            if (IsRef(cur) || copied_from.count(vid) || refs.count(vid)) nulls.insert(vid);
            continue;
        }
        // The class a folded set shares may not be what its uses take.
        if (val.types.size() == 1 && (!val.folded || accepted(*val.types.begin()))) {
            var->set_type(*val.types.begin());
            continue;
        }
        auto common = [&](const std::string& t) {
            return IsRef(t) && t != kObject && accepted(t) &&
                   std::all_of(val.types.begin(), val.types.end(),
                               [&](const std::string& v) { return h.Is(v, t); });
        };
        if (common(cur)) {
            continue;
        }
        std::string pick;
        for (const auto& c : h.Classes(*val.types.begin()))
            if (common(c)) { pick = c; break; }
        // No common superclass: an interface, when a use asks for one. With no
        // use to choose by, `Object` says as much.
        if (pick.empty())
            for (const auto& r : req)
                if (common(r)) { pick = r; break; }
        if (pick.empty() && IsRef(cur) && cur != kObject) {
            // A class whose supertypes are not known may still be a `cur`.
            const bool possible =
                (val.types.count(cur) || req.count(cur)) &&
                std::none_of(val.types.begin(), val.types.end(),
                             [&](const std::string& t) { return h.IsNot(t, cur); }) &&
                std::none_of(req.begin(), req.end(),
                             [&](const std::string& r) { return h.IsNot(cur, r); });
            if (possible) continue;
        }
        var->set_type(pick.empty() ? kObject : pick);
    }

    // Copies of null have one type together, the first their uses all take.
    std::map<std::string, std::set<std::string>> beside;
    for (const auto& [dst, srcs] : copied_from)
        for (const auto& src : srcs) {
            if (!nulls.count(src)) continue;
            if (nulls.count(dst)) {
                beside[src].insert(dst);
                beside[dst].insert(src);
            } else if (auto it = vars.find(dst); it != vars.end()) {
                const std::string t = it->second->get_type();
                if (IsRef(t) && t != kObject) required[src].insert(t);
            }
        }
    while (!nulls.empty()) {
        std::vector<std::string> group{*nulls.begin()};
        nulls.erase(nulls.begin());
        for (size_t i = 0; i < group.size(); ++i)
            for (const auto& next : beside[group[i]])
                if (nulls.erase(next)) group.push_back(next);
        Types req, cur;
        for (const auto& vid : group) {
            req.insert(required[vid].begin(), required[vid].end());
            cur.insert(vars[vid]->get_type());
        }
        auto accepted = [&](const std::string& t) {
            return IsRef(t) && std::all_of(req.begin(), req.end(),
                                           [&](const std::string& r) { return h.Is(t, r); });
        };
        if (cur.size() == 1 && accepted(*cur.begin())) continue;
        auto best = std::find_if(req.begin(), req.end(), accepted);
        for (const auto& vid : group)
            vars[vid]->set_type(best == req.end() ? kObject : *best);
    }

    // A copy holds what its source is declared as, which may be less than the values
    // that reach it. Its uses are uses of the source, so that type does for them.
    // Each step moves up the superclasses of one version, strictly: crafted classes
    // may extend one another.
    // What is thrown keeps its type, which the callers must handle, and so does an
    // array with its elements, which are used as more than an element of the source.
    // A copy left below its source casts it, when what reaches it is of that type.
    std::set<std::string> kept;
    for (const auto& [_, in] : all) {
        if (const auto* th = dynamic_cast<const ThrowExpression*>(in.get()))
            kept.insert(th->ref_id());
        const auto rhs = in ? in->get_rhs() : std::vector<IRFormPtr>{};
        if (rhs.empty()) continue;
        if (const auto* al = dynamic_cast<const ArrayLoadExpression*>(rhs[0].get()))
            kept.insert(al->array_id());
    }
    auto below = [&](const std::string& t, const std::string& super) {
        return IsRef(t) && IsRef(super) && h.Is(t, super) && !h.Is(super, t);
    };
    std::map<std::string, std::vector<std::string>> copied_to;
    for (const auto& [dst, srcs] : copied_from)
        for (const auto& src : srcs) copied_to[src].push_back(dst);
    for (const auto& [src, _] : copied_to) todo.push_back(src);
    while (!todo.empty()) {
        const std::string src = std::move(todo.front());
        todo.pop_front();
        const auto from = vars.find(src);
        if (from == vars.end()) continue;
        const std::string t = from->second->get_type();
        if (!IsRef(t) || t == kObject) continue;
        for (const auto& dst : copied_to[src]) {
            const auto to = vars.find(dst);
            if (to == vars.end() || kept.count(dst) || !below(to->second->get_type(), t))
                continue;
            to->second->set_type(t);
            todo.push_back(dst);
        }
    }
    bool cast = false;
    for (NodeBase* n : graph.nodes) {
        auto* bb = dynamic_cast<BasicBlock*>(n);
        if (!bb) continue;
        int loc = bb->ins_range_lo;
        for (IRFormPtr& in : bb->ins) {
            const int at = loc++;
            const auto* mv = AsCopy(in.get());
            const auto to = mv ? vars.find(mv->lhs_id()) : vars.end();
            if (to == vars.end()) continue;
            const IRFormPtr src = mv->get_rhs()[0];
            const std::string t = to->second->get_type();
            // An `Object` is cast where it is read (CastAt).
            if (src->get_type() == kObject || !below(t, src->get_type())) continue;
            const Value v =
                Reaching(mv->rhs_id(), at, ud, value, cls_name, declared_params, h);
            if (std::any_of(v.types.begin(), v.types.end(),
                            [&](const std::string& vt) { return !h.Is(vt, t); }))
                continue;
            in = std::make_shared<AssignExpression>(
                mv->var_map.at(mv->lhs_id()),
                std::make_shared<CheckCastExpression>(src, GetType(t), t));
            cast = true;
        }
    }
    if (cast) graph.number_ins();  // the same numbers, for the new instructions

    // The array each instruction finds in a variable that holds others too.
    for (const auto& [loc, in] : all) {
        if (!in) continue;
        auto record = [&, loc = loc](IRForm* f) {
            auto* use = dynamic_cast<ArrayUse*>(f);
            if (!use) return;
            const auto* al = dynamic_cast<const ArrayLoadExpression*>(f);
            const auto* len = dynamic_cast<const ArrayLengthExpression*>(f);
            const auto* as = dynamic_cast<const ArrayStoreInstruction*>(f);
            const std::string& vid =
                al ? al->array_id() : len ? len->array_id() : as->array_id();
            const Value v = Reaching(vid, loc, ud, value, cls_name, declared_params, h);
            if (v.types.empty()) return;
            const std::string objects = "[" + kObject;
            if (v.types.size() == 1 && v.types.begin()->front() == '[')
                use->set_array_use(*v.types.begin());
            else if (std::all_of(v.types.begin(), v.types.end(),
                                 [&](const std::string& t) { return h.Is(t, objects); }))
                use->set_array_use(objects);
        };
        record(in.get());
        for (const auto& r : in->get_rhs()) record(r.get());
    }
}

void CastImpossibleTests(Graph& graph, const DirectSupertypesFn& supertypes) {
    Hierarchy h(supertypes);
    // over an explicit stack: an expression tree is as deep as the input makes it
    std::unordered_set<IRForm*> seen;
    std::vector<IRForm*> stack;
    for (NodeBase* n : graph.nodes)
        if (auto* bb = dynamic_cast<BasicBlock*>(n))
            for (auto& [_, ins] : bb->get_loc_with_ins())
                if (ins) stack.push_back(ins.get());
    while (!stack.empty()) {
        IRForm* f = stack.back();
        stack.pop_back();
        if (!seen.insert(f).second) continue;
        for (auto& [_, v] : f->var_map)
            if (v) stack.push_back(v.get());
        for (auto& r : f->get_rhs())
            if (r) stack.push_back(r.get());
        std::string operand, cls;
        if (auto* be = dynamic_cast<BinaryExpression*>(f); be && be->op() == "instanceof") {
            auto it = be->var_map.find(be->arg2_id());
            if (it == be->var_map.end()) continue;
            if (auto* c = dynamic_cast<const BaseClass*>(it->second.get())) cls = c->clsdesc();
            operand = be->arg1_id();
        } else if (auto* cc = dynamic_cast<CheckCastExpression*>(f)) {
            cls = cc->clsdesc();
            operand = cc->arg_id();
        }
        auto it = f->var_map.find(operand);
        if (it == f->var_map.end() || !it->second || !IsRef(cls)) continue;
        const std::string t = it->second->get_type();
        if (IsRef(t) && Unrelated(h, t, cls))
            it->second = std::make_shared<CheckCastExpression>(
                it->second, "java.lang.Object", kObject);
    }
}

}  // namespace dexkit::dad
