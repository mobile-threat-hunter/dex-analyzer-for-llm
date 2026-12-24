// writer.cpp — DAD-faithful Java emission via Visitor pattern.
//
// Each visit_X method is a 1:1 port of androguard/decompiler/writer.py.
// IRForm::Accept(Visitor&) calls into these visit_X overrides, mirroring
// DAD's `op.visit(self)` dispatch.

#include "writer.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>

#include "dataflow.h"  // ScopeEscapingDefs (dexllm#122)
#include "mutf8.h"
#include "opcode_ins.h"  // Op::EQUAL etc.
#include "util.h"
#include "visitor.h"

namespace dexkit::dad {

namespace {

std::string_view StripClassDesc(std::string_view d) {
    if (d.size() >= 2 && d.front() == 'L' && d.back() == ';') {
        return d.substr(1, d.size() - 2);
    }
    return d;
}

}  // namespace

// ============================================================================
// FormatLongLiteral (dexllm#92 — see writer.h)
// ============================================================================
std::string FormatLongLiteral(int64_t value) {
    return std::to_string(value) + "L";
}

// ============================================================================
// FormatFloatLiteral / FormatDoubleLiteral (dexllm#118 — see writer.h)
// ============================================================================
namespace {
// `%.<precision>g`, except that a locale's decimal comma never gets in.
template <typename T>
std::string GeneralDigits(T value, int precision) {
    char buf[48];
    const auto r = std::to_chars(buf, buf + sizeof(buf), value,
                                 std::chars_format::general, precision);
    return std::string(buf, r.ptr);
}
}  // namespace

std::string FormatFloatLiteral(float f) {
    if (std::isnan(f)) return "Float.NaN";
    if (std::isinf(f)) {
        return f > 0 ? "Float.POSITIVE_INFINITY" : "Float.NEGATIVE_INFINITY";
    }
    return GeneralDigits(f, 9) + "f";
}

std::string FormatDoubleLiteral(double d) {
    if (std::isnan(d)) return "Double.NaN";
    if (std::isinf(d)) {
        return d > 0 ? "Double.POSITIVE_INFINITY" : "Double.NEGATIVE_INFINITY";
    }
    std::string s = GeneralDigits(d, 17);
    if (s.find_first_of(".e") == std::string::npos) s += ".0";
    return s;
}

// ============================================================================
// EscapeJavaString
// ============================================================================
std::string EscapeJavaString(std::string_view raw) {
    // Dex strings are MUTF-8. We decode them to the SAME UTF-16 code units ART
    // builds in a mirror::String (mutf8::Mutf8ToUtf16), then render each unit as
    // Java source text: a BMP non-surrogate becomes readable UTF-8 (연결, 中文),
    // a surrogate or control char becomes a `\uXXXX` escape (so a supplementary
    // char stays the `😀`-style surrogate PAIR ART keeps in memory). This
    // diverges from DAD (writer.py:757 `string()` ASCII-escapes everything via
    // `unicode-escape`) but is far more useful for a triage tool reading e.g.
    // localized phishing strings, agrees with the AST path (dast.cpp), and is
    // valid UTF-8 for pybind11. Java-source metacharacters are escaped first.
    std::string out;
    out.reserve(raw.size() + 2);
    out += '"';
    for (uint16_t u : mutf8::Mutf8ToUtf16(raw)) {
        switch (u) {
            case '\\': out += "\\\\"; continue;
            case '"':  out += "\\\""; continue;
            // DAD writer.py:766 escapes single-quote in string literals too.
            // Java doesn't require it but DAD always emits `\'` — match for parity.
            case '\'': out += "\\'";  continue;
            case '\n': out += "\\n";  continue;
            case '\r': out += "\\r";  continue;
            case '\t': out += "\\t";  continue;
            default: break;
        }
        mutf8::AppendUtf16Escaped(out, u);
    }
    out += '"';
    return out;
}

// ============================================================================
// Writer — full DAD-aligned implementation.
//
// Class derives from Visitor so visit_X overrides actually dispatch through
// the IR's Accept methods. Block-level Emit* methods stay as direct dispatch
// since BasicBlock::Visit isn't yet wired.
// ============================================================================

// dexllm#132: `A | B | C`, the type part of a multi-catch clause, in
// try-table order.
static std::string MultiCatchText(const std::vector<std::string>& alts) {
    std::string out;
    for (size_t i = 0; i < alts.size(); ++i) {
        if (i) out += " | ";
        out += GetType(alts[i]);
    }
    return out;
}

// Helper: forward Writer's Visitor interface onto its EmitExpr replacement.
class WriterImpl : public Visitor {
public:
    explicit WriterImpl(Writer* w) : w_(w) {}

    // ─── primitive emission ──────────────────────────────────────────────
    void write(std::string_view s) override { w_->Write(s); }
    void inc_ind(int n) override { w_->IncIndent(n); }
    void dec_ind(int n) override { w_->DecIndent(n); }
    void end_ins() override { w_->EndIns(); }
    void write_ind() override { w_->WriteIndent(); }

    // ─── visit_decl: DAD writer.py:452 ────────────────────────────────────
    void visit_decl(Variable* var) override {
        if (!var) return;
        if (var->declared) return;
        std::string vt = var->get_type();
        if (vt.empty()) vt = "unknownType";
        w_->WriteIndent();
        w_->Write(GetType(declared_type(vt)));
        w_->Write(" v");
        std::string nm = var->name;
        if (!nm.empty() && nm.front() == 'v') nm.erase(0, 1);
        w_->Write(nm);
        NoteWrittenName(w_->snap_->meta.cls_name, "v" + nm);  // dexllm#129
        w_->EndIns();
        var->declared = true;
    }

    // ─── visit_constant: DAD writer.py:461 (split per overload) ──────────
    void visit_constant_int(int64_t value) override {
        w_->Write(std::to_string(value));
    }
    void visit_constant_long(int64_t value) override {
        w_->Write(FormatLongLiteral(value));
    }
    void visit_constant_double(double value) override {
        // dexllm#67: `%g` is six significant figures — `Double.MAX_VALUE` printed
        // `1.79769e+308`, and the AST (which renders the same node through
        // `PyFloatRepr`) disagreed with it. Use the round-trip formatter the
        // return-literal and EncodedValue paths already use, which also renders
        // NaN/±Inf as valid Java instead of `nan`/`inf`. Unreachable before this
        // change: every `const*` opcode builds an INTEGER-typed Constant.
        w_->Write(FormatDoubleLiteral(value));
    }
    void visit_constant_float(float value) override {
        w_->Write(FormatFloatLiteral(value));
    }
    void visit_constant_string(std::string_view value) override {
        // DAD writer.py:734 visit_constant → `string(cst)` ALWAYS quotes/escapes
        // a str constant. A const-string whose value is "true"/"false" is still a
        // String literal (e.g. `Boolean.parseBoolean("true")`) — quote it. The
        // boolean (type "Z") path is visit_constant_bool, kept separate.
        w_->Write(EscapeJavaString(value));
    }
    void visit_constant_bool(bool value) override {
        w_->Write(value ? "true" : "false");
    }

    // ─── visit_base_class: DAD writer.py:468 ─────────────────────────────
    void visit_base_class(std::string_view cls) override {
        // DAD writes raw class name. Render dotted Java form.
        if (cls.empty()) return;
        // For raw "Lcom/X;" / "[I" etc., apply GetType. For pre-stripped
        // names (e.g., from BaseClass.cls which already underwent get_type),
        // emit as-is. Heuristic: if starts with 'L' and ends with ';',
        // apply GetType; otherwise emit raw.
        if (cls.size() >= 2 && cls.front() == 'L' && cls.back() == ';') {
            w_->Write(GetType(cls));
        } else {
            w_->Write(cls);
        }
    }

    // ─── visit_variable: DAD writer.py:472 ───────────────────────────────
    void visit_variable(Variable* var) override {
        if (!var) return;
        if (!var->declared) {
            std::string vt = var->get_type();
            if (vt.empty()) vt = "unknownType";
            w_->Write(GetType(declared_type(vt)));
            w_->Write(" ");
            var->declared = true;
        }
        // DAD: 'v%s' % var.name where var.name is just the register number.
        // In our port, Variable.name == Variable.v_ == "v3" (full string).
        // Strip leading 'v' to avoid double-prefix.
        std::string nm = var->name;
        if (!nm.empty() && nm.front() == 'v') nm.erase(0, 1);
        w_->Write("v");
        w_->Write(nm);
        NoteWrittenName(w_->snap_->meta.cls_name, "v" + nm);  // dexllm#129
    }

    // ─── visit_param: DAD writer.py:484 ──────────────────────────────────
    void visit_param(std::string_view name, std::string_view /*type_desc*/) override {
        w_->Write("p");
        // DAD's param value is an int register; our `name` is "vN" string.
        // Strip the leading 'v' if present so output is "pN".
        if (!name.empty() && name.front() == 'v') name.remove_prefix(1);
        w_->Write(name);
        NoteWrittenName(w_->snap_->meta.cls_name, "p" + std::string(name));  // dexllm#129
    }

    void visit_this() override { w_->Write("this"); }
    void visit_super() override { w_->Write("super"); }

    // ─── visit_assign: DAD writer.py:494 ─────────────────────────────────
    void visit_assign(IRForm* lhs, IRForm* rhs) override {
        if (lhs != nullptr) {
            return write_inplace_if_possible(lhs, rhs);
        }
        w_->WriteIndent();
        visit_ins(rhs);
        // DAD: if not self.skip: self.end_ins(). skip lives on Writer now.
        if (!w_->skip_) w_->EndIns();
    }

    // ─── visit_move_result: DAD writer.py:502 ────────────────────────────
    void visit_move_result(IRForm* lhs, IRForm* rhs) override {
        write_ind_visit_end(lhs, " = ", rhs);
    }

    // ─── visit_move: DAD writer.py:505 ───────────────────────────────────
    void visit_move(IRForm* lhs, IRForm* rhs) override {
        if (lhs != rhs) write_inplace_if_possible(lhs, rhs);
    }

    // ─── visit_astore: DAD writer.py:509 ─────────────────────────────────
    void visit_astore(IRForm* array, IRForm* index, IRForm* rhs,
                      std::string_view kind, std::string_view array_use) override {
        w_->WriteIndent();
        emit_array(array, array_use);
        w_->Write("[");
        emit_int(index);
        w_->Write("] = ");
        // `dArr[i] = <raw-bits int const>` → `= 0.5`; dexllm#102: `flags[i] =
        // true` (aput-boolean), `arr[i] = null` (aput-object).
        const std::string at = ArrayUseType(array, array_use);
        emit_at(ConstContext::Value, ArrayStorePositionType(kind, at), rhs);
        w_->EndIns();
    }

    // ─── visit_put_static: DAD writer.py:518 ─────────────────────────────
    void visit_put_static(std::string_view cls, std::string_view name,
                          std::string_view ftype, IRForm* rhs) override {
        w_->WriteIndent();
        w_->Write(cls);
        w_->Write(".");
        w_->Write(name);
        w_->Write(" = ");
        emit_at(ConstContext::Value, ftype, rhs);
        w_->EndIns();
    }

    // ─── visit_put_instance: DAD writer.py:524 ───────────────────────────
    void visit_put_instance(IRForm* lhs, std::string_view name,
                            std::string_view ftype, IRForm* rhs,
                            std::string_view owner) override {
        NoteCapturedFieldWrite(w_->snap_->meta.cls_name, owner, name);  // dexllm#129
        w_->WriteIndent();
        emit_base_maybe_cast(lhs, owner);  // `((Owner) v).field = …` for Object v
        w_->Write(".");
        w_->Write(name);
        w_->Write(" = ");
        // `this.doubleField = <raw-bits int const>` → `= 0.5`; dexllm#102:
        // `this.flag = true`, `this.listener = null`.
        emit_at(ConstContext::Value, ftype, rhs);
        w_->EndIns();
    }

    // ─── visit_new: DAD writer.py:535 ────────────────────────────────────
    void visit_new(std::string_view atype, NewInstance* /*data*/) override {
        w_->Write("new ");
        w_->Write(GetType(atype));
    }

    // Beyond-DAD (LLM-comprehension): emit `((target) base)` when `base` is an
    // Object-typed variable used where a MORE SPECIFIC reference type is known
    // (a field owner, an array element), else emit `base` verbatim. Makes each
    // Object-var use type-explicit for the consuming LLM. `this` is never cast
    // (its type is the class); a no-op Object→Object target is skipped.
    void emit_base_maybe_cast(IRForm* base, std::string_view target) {
        if (base && !dynamic_cast<ThisParam*>(base)
            && base->get_type() == "Ljava/lang/Object;"
            && !target.empty() && target != "java.lang.Object"
            && target != "Object") {
            w_->Write("((");
            w_->Write(std::string(target));
            w_->Write(") ");
            visit_ins(base);
            w_->Write(")");
        } else {
            visit_ins(base);
        }
    }

    // dexllm#129 — the text a captured value is written as inside the body:
    // the site's own name for it. Only a value with no side effect can be
    // read again there; anything else leaves the class un-inlined.
    std::string pure_text(IRForm* a, const AnonymousClassInfo& info) {
        if (dynamic_cast<ThisParam*>(a)) {
            if (!info.site_this_nameable) return {};
            return GetType(w_->snap_->meta.cls_name) + ".this";
        }
        // The body reads the value as it was at construction, so the name
        // must hold that value for the whole method: a parameter never
        // written, a local written once.
        if (auto* pa = dynamic_cast<Param*>(a)) {
            if (defs_of(pa->Vid()) != 0) return {};
            std::string nm = pa->v();  // visit_param writes the register
            if (!nm.empty() && nm.front() == 'v') nm.erase(0, 1);
            return "p" + nm;
        }
        if (auto* v = dynamic_cast<Variable*>(a)) {
            if (!v->declared || defs_of(v->Vid()) != 1) return {};
            std::string nm = v->name;
            if (!nm.empty() && nm.front() == 'v') nm.erase(0, 1);
            return "v" + nm;
        }
        return {};
    }

    // How many instructions of this method define `vid`.
    int defs_of(const std::string& vid) const {
        int n = 0;
        for (const auto& [loc, ins] : w_->graph_->loc_to_ins) {
            if (!ins) continue;
            if (auto lhs = ins->GetLhsId(); lhs && *lhs == vid) ++n;
        }
        return n;
    }

    // dexllm#129 — a variable of an anonymous class written inline in this
    // method is declared with the type the inline text names (its base): no
    // source can name the anonymous class itself.
    std::string declared_type(const std::string& vt) {
        AnonymousInliner* inliner = CurrentAnonymousInliner();
        if (inliner == nullptr || vt.size() < 3 || vt.front() != 'L') return vt;
        const MethodMeta& m = w_->snap_->meta;
        auto info = inliner->Find(vt, m.cls_name + "->" + m.name + m.proto);
        return info ? info->base : vt;
    }

    // dexllm#129 — `new Outer$1(args)` of an anonymous class constructed only
    // here is written as `new Base(super_args) { body }`, as jadx does.
    bool try_inline_anonymous(IRForm* base, const std::vector<std::string>& ptype,
                              const std::vector<IRForm*>& args) {
        auto* ni = dynamic_cast<NewInstance*>(base);
        AnonymousInliner* inliner = CurrentAnonymousInliner();
        if (ni == nullptr || inliner == nullptr) return false;
        const MethodMeta& m = w_->snap_->meta;
        const std::string site = m.cls_name + "->" + m.name + m.proto;
        auto info = inliner->Find(ni->get_type(), site);
        if (!info || args.size() != info->captured_field.size()) return false;
        std::vector<bool> to_super(args.size(), false);
        for (uint32_t i : info->super_args) {
            if (i >= args.size()) return false;
            to_super[i] = true;
        }
        std::vector<std::string> captures(args.size());
        for (size_t i = 0; i < args.size(); ++i) {
            if (to_super[i]) continue;
            // A captured value is read again in the body, and a dropped one
            // not at all: neither may have a side effect.
            std::string t = args[i] ? pure_text(args[i], *info) : std::string{};
            if (t.empty()) return false;
            if (!info->captured_field[i].empty()) captures[i] = std::move(t);
        }
        std::optional<std::string> body;
        try {
            body = inliner->RenderBody(*info, captures);
        } catch (const std::exception&) {
            return false;  // the class stays by name, as it does when refused
        }
        if (!body) return false;
        // Each superclass argument at the type the bytecode's constructor
        // declares: `new Base(x)` is resolved by Java overload rules, and an
        // argument of another type could bind another constructor.
        if (info->super_params.size() != info->super_args.size()) return false;
        w_->Write("new ");
        w_->Write(GetType(info->base));
        w_->Write("(");
        for (size_t k = 0; k < info->super_args.size(); ++k) {
            if (k > 0) w_->Write(", ");
            const uint32_t i = info->super_args[k];
            const std::string& declared = info->super_params[k];
            // An integer constant is spelled for its position by emit_arg_at
            // (a null cast, a narrowing cast, a literal); a String or a
            // class literal is not, and an Object-typed variable is cast there.
            const std::string at = args[i] ? args[i]->get_type() : std::string{};
            const bool int_const = dynamic_cast<Constant*>(args[i]) != nullptr &&
                                   at.size() == 1;
            const bool cast = args[i] && !int_const && at != declared &&
                              at != "Ljava/lang/Object;";
            if (cast) {
                w_->Write("((");
                w_->Write(GetType(declared));
                w_->Write(") ");
            }
            emit_arg_at(args[i], declared);
            if (cast) w_->Write(")");
        }
        w_->Write(") {\n");
        const std::string indent = w_->Space() + "    ";
        std::string_view rest = *body;
        while (!rest.empty()) {
            size_t nl = rest.find('\n');
            std::string_view line = rest.substr(0, nl);
            if (!line.empty()) {
                w_->Write(indent);
                w_->Write(line);
            }
            w_->Write("\n");
            if (nl == std::string_view::npos) break;
            rest.remove_prefix(nl + 1);
        }
        w_->Write(w_->Space());
        w_->Write("}");
        return true;
    }

    // One invocation argument, as visit_invoke writes it.
    void emit_arg(size_t i, const std::vector<std::string>& ptype,
                  const std::vector<IRForm*>& args) {
        // A float/double param passed a raw-IEEE-bits int constant — emit
        // the literal (e.g. `Math.pow(x, 2.4)` not `Math.pow(x, raw-bits)`).
        emit_arg_at(args[i], i < ptype.size() ? std::string_view(ptype[i])
                                              : std::string_view());
    }

    // One argument at a position of declared type `pt`.
    void emit_arg_at(IRForm* arg, std::string_view pt) {
        // dexllm#102: an invocation context — Z / reference / F / D, and an
        // explicit narrowing cast at a B / S / C parameter.
        emit_at(ConstContext::Argument, pt, arg);
    }

    // ─── visit_invoke: DAD writer.py:542 ─────────────────────────────────
    void visit_invoke(std::string_view name, IRForm* base,
                      const std::vector<std::string>& ptype,
                      std::string_view /*rtype*/,
                      const std::vector<IRForm*>& args,
                      InvokeInstruction* invokeInstr) override {
        if (name == "<init>" && try_inline_anonymous(base, ptype, args)) return;
        if (auto* tp = dynamic_cast<ThisParam*>(base)) {
            if (name == "<init>") {
                if (constructor_ && args.empty()) {
                    // DAD: skip the implicit `this()` super-call.
                    w_->skip_ = true;
                    return;
                }
                // DAD writer.py:548-552 — if target class differs from base's
                // own type, this is a super-call. Set the super flag so
                // ThisParam::Accept emits "super" instead of "this".
                if (invokeInstr) {
                    std::string base_type_java = GetType(tp->get_type());
                    if (base_type_java != invokeInstr->cls()) {
                        tp->super_flag = true;
                    }
                }
            }
        }
        // Beyond-DAD (LLM-comprehension): a conflated register typed `Object`
        // used as a method RECEIVER gets an explicit `((DeclClass) v).m()` cast
        // (the method's declaring class), so `Object v; v.m()` — which would not
        // compile and hides the receiver's real type — becomes an explicit,
        // type-clear call for the consuming LLM. Skip `this`/super and <init>.
        bool base_casted = false;
        if (invokeInstr && base && name != "<init>"
            && !dynamic_cast<ThisParam*>(base)
            && base->get_type() == "Ljava/lang/Object;"
            && !invokeInstr->cls().empty()
            && invokeInstr->cls() != "java.lang.Object"
            && invokeInstr->cls() != "Object") {  // no-op Object→Object cast
                                                  // (an Object method: getClass /
                                                  // equals / hashCode / …)
            w_->Write("((");
            w_->Write(invokeInstr->cls());
            w_->Write(") ");
            visit_ins(base);
            w_->Write(")");
            base_casted = true;
        }
        if (!base_casted) visit_ins(base);
        if (name != "<init>") {
            w_->Write(".");
            w_->Write(name);
        }
        w_->Write("(");
        bool first = true;
        for (size_t i = 0; i < args.size(); ++i) {
            if (!first) w_->Write(", ");
            first = false;
            emit_arg(i, ptype, args);
        }
        w_->Write(")");
        // dexllm#67 (beyond-DAD): an invoke-custom's bootstrap chain is a
        // RECONSTRUCTION of what the runtime does with the call site, not
        // instructions the dex contains. Say so, as jadx does — without it the
        // expanded chain reads as literal bytecode. Set on the outermost node of
        // the chain only, and inert for every other invoke.
        if (invokeInstr && invokeInstr->call_site_marker) {
            w_->Write(" /* invoke-custom */");
        }
    }

    void visit_return_void() override {
        // Beyond-DAD: `return` is a compile error inside a static initializer
        // (JLS §8.7), so drop a <clinit>'s return-void when it is in TAIL
        // POSITION (nothing executes after it → fall-through is equivalent). A
        // genuinely-early return (code runs after it on the fall-through path)
        // has tail_pos_ == false and is kept DAD-faithful. (Pairs with the
        // `static { }` header fix in WriteMethod.)
        if (w_->is_clinit_ && w_->tail_pos_) return;
        w_->WriteIndent();
        w_->Write("return");
        w_->EndIns();
    }
    void visit_return(IRForm* arg) override {
        w_->WriteIndent();
        w_->Write("return ");
        // Beyond-DAD: every `const*` opcode builds the value as an integer-typed
        // Constant (DAD opcode_ins.py:263+ — `Constant(val, 'I'/'J')`), so the
        // returned constant carries no boolean/reference/float/double type. DAD
        // emits the raw int verbatim, which is uncompilable when the method
        // returns Z / a reference / F / D. The declared return type is the
        // ground truth, so we render a spec-correct literal. Same precedent as
        // the catch (primitive) → Throwable clamp (no *DADFaithful sibling —
        // parity suites don't assert return emission; e2e improves where DAD
        // was invalid). Non-constant returns and type-matched returns fall
        // through to normal emission.
        // One rule for every typed position: `ConstantAt` (dexllm#102), shared
        // with the AST's ReturnStatement.
        static const std::string kEmptyRet;
        const std::string& rt =
            w_->snap_ ? w_->snap_->meta.ret_type : kEmptyRet;
        emit_at(ConstContext::Value, rt, arg);
        w_->EndIns();
    }
    void visit_nop() override {}

    void visit_switch(IRForm* arg) override { emit_int(arg); }

    void visit_check_cast(IRForm* arg, std::string_view atype) override {
        w_->Write("((");
        w_->Write(atype);
        w_->Write(") ");
        // dexllm#102: a check-cast's target is always a reference type, so an
        // untyped constant there is the null reference — `(Void[]) null`.
        emit_at(ConstContext::Value, "Ljava/lang/Object;", arg);
        w_->Write(")");
    }

    void visit_aload(IRForm* array, IRForm* index,
                     std::string_view array_use) override {
        emit_array(array, array_use);
        w_->Write("[");
        emit_int(index);
        w_->Write("]");
    }
    void visit_alength(IRForm* array, std::string_view array_use) override {
        emit_array(array, array_use);
        w_->Write(".length");
    }
    void visit_new_array(std::string_view atype, IRForm* size) override {
        // DAD: get_type(atype[1:]) — strip leading '[' from "[I" → "I" → "int".
        std::string_view inner = atype;
        if (!inner.empty() && inner.front() == '[') inner.remove_prefix(1);
        // Beyond-DAD: the size goes first (`new int[n][]`); DAD writes
        // `new int[][n]`, which does not parse.
        size_t dims = 0;
        while (dims < inner.size() && inner[dims] == '[') ++dims;
        w_->Write("new ");
        w_->Write(GetType(inner.substr(dims)));
        w_->Write("[");
        emit_int(size);
        w_->Write("]");
        for (; dims; --dims) w_->Write("[]");
    }
    void visit_filled_new_array(std::string_view atype, int /*size*/,
                                const std::vector<IRForm*>& args) override {
        w_->Write("new ");
        w_->Write(GetType(atype));
        w_->Write(" {");
        // dexllm#117: an element is a typed position like an aput-object one, so
        // a `0` in a reference array is `null`.
        const std::string elem = FilledArrayElementPositionType(atype);
        for (size_t i = 0; i < args.size(); ++i) {
            emit_at(ConstContext::Value, elem, args[i]);
            if (i + 1 < args.size()) w_->Write(", ");
        }
        // DAD writer.py:652 writes '})' here, and nothing opens the ')' it
        // closes - so every filled-new-array line was unbalanced Java
        // (dexllm#96). Beyond-DAD emit fix: close the initializer only. The
        // AST (dast ArrayInitializer) never carried the ')'.
        w_->Write("}");
    }

    void visit_fill_array(IRForm* array, FillArrayExpression* owner) override {
        w_->WriteIndent();
        visit_ins(array);
        w_->Write(" = {");
        if (owner) {
            // Beyond-DAD (dexllm#93): DAD writes each element as the integer
            // the payload holds, so a `float[]` read `1065353216` for `1f`.
            const char elem = FillArrayElementType(*owner);
            const auto& values = owner->value();
            for (size_t i = 0; i < values.size(); ++i) {
                if (i > 0) w_->Write(", ");
                if (elem == 'F') {
                    const uint32_t bits = static_cast<uint32_t>(values[i]);
                    float f; std::memcpy(&f, &bits, sizeof(f));
                    w_->Write(FormatFloatLiteral(f));
                } else if (elem == 'D') {
                    const uint64_t bits = static_cast<uint64_t>(values[i]);
                    double d; std::memcpy(&d, &bits, sizeof(d));
                    w_->Write(FormatDoubleLiteral(d));
                } else if (elem == 'J') {
                    w_->Write(FormatLongLiteral(values[i]));
                } else if (elem == 'C') {
                    // a char is unsigned; the payload was read as a signed u2
                    w_->Write(std::to_string(static_cast<uint16_t>(values[i])));
                } else if (elem == 'Z' && (values[i] == 0 || values[i] == 1)) {
                    w_->Write(values[i] ? "true" : "false");
                } else {
                    w_->Write(std::to_string(values[i]));
                }
            }
        }
        w_->Write("}");
        w_->EndIns();
    }

    void visit_move_exception(Variable* var,
                              MoveExceptionExpression* data) override {
        if (!var) return;
        var->declared = true;
        // Variable's type can be empty if SplitVariables replaced it without
        // copying over the exception type (only the original var got the
        // type set by MoveExceptionExpression ctor). Fall back to the
        // MoveException's own `type` field, which always holds the catch
        // type from the snapshot's exception handler.
        std::string vt = var->get_type();
        // A caught exception is always a reference type (a Throwable subclass);
        // a catch type descriptor is always `Lcls;`. When type inference put an
        // invalid descriptor on the catch variable (a primitive like "I"/"Z" or
        // an array "[..."), `catch (int v)` / `catch (Object[] v)` is uncompilable
        // Java. DAD emits these verbatim (its `Constant`/type-inference quirk);
        // we deliberately diverge to spec-correct output: prefer the actual
        // catch-handler type carried on the MoveException, else Throwable.
        auto is_ref_catch = [](const std::string& t) {
            return t.size() >= 2 && t.front() == 'L' && t.back() == ';';
        };
        // dexllm#130: a catch clause names the class the HANDLER catches, so
        // the handler type wins over the variable's inferred type whenever it
        // is a reference. The variable's type is a reference that is not a
        // Throwable when the move-exception def never reached SplitVariables
        // (its value is unused) or a merged def won the version's type.
        if (data && is_ref_catch(data->get_type())) vt = data->get_type();
        else if (!is_ref_catch(vt)) vt = "Ljava/lang/Throwable;";
        // dexllm#132: a handler several catch types share is a multi-catch;
        // the variable keeps their join (Throwable) as its own type.
        const bool multi = catch_alts_ && catch_alts_->size() > 1;
        // A multi-catch parameter cannot be assigned, so a reassigned one
        // names the join and keeps the types in a comment.
        if (multi && !(data && data->reassigned))
            w_->Write(MultiCatchText(*catch_alts_));
        else
            w_->Write(GetType(vt));
        w_->Write(" v");
        std::string nm = var->name;
        if (!nm.empty() && nm.front() == 'v') nm.erase(0, 1);
        w_->Write(nm);
        if (multi && data && data->reassigned)
            w_->Write(" /* " + MultiCatchText(*catch_alts_) + " */");
        NoteWrittenName(w_->snap_->meta.cls_name, "v" + nm);  // dexllm#129
    }

    void visit_monitor_enter(IRForm* ref) override {
        w_->WriteIndent();
        w_->Write("synchronized(");
        visit_ins(ref);
        w_->Write(") {\n");
        w_->IncIndent();
    }
    void visit_monitor_exit(IRForm* /*ref*/) override {
        w_->DecIndent();
        w_->WriteIndent();
        w_->Write("}\n");
    }

    void visit_throw(IRForm* ref) override {
        w_->WriteIndent();
        w_->Write("throw ");
        // dexllm#102: only a reference is throwable — `throw null`.
        emit_at(ConstContext::Value, "Ljava/lang/Throwable;", ref);
        w_->EndIns();
    }

    // Beyond-DAD (dexllm#102): render an untyped integer Constant in the
    // declared type of the position that consumes it. WHAT it means is decided
    // by `ConstantAt` (instruction.h) — the one definition the AST emitter
    // shares; this only spells the answer. Returns true if it emitted.
    bool emit_const_at(ConstContext ctx, std::string_view target,
                       IRForm* operand) {
        const auto lit = ConstantAt(ctx, target, operand);
        if (!lit) return false;
        using K = ConstLiteral::Kind;
        switch (lit->kind) {
            case K::Bool: w_->Write(lit->raw ? "true" : "false"); break;
            case K::Null: w_->Write("null"); break;
            case K::NullCast:
                // dexllm#109: the spelling a check-cast of null gets
                w_->Write("((");
                w_->Write(GetType(std::string(target)));
                w_->Write(") null)");
                break;
            case K::Float: {
                const uint32_t bits = static_cast<uint32_t>(lit->raw);
                float f; std::memcpy(&f, &bits, sizeof(f));
                w_->Write(FormatFloatLiteral(f));
                break;
            }
            case K::Double: {
                const uint64_t bits = static_cast<uint64_t>(lit->raw);
                double d; std::memcpy(&d, &bits, sizeof(d));
                w_->Write(FormatDoubleLiteral(d));
                break;
            }
            case K::NarrowCast:
                // the spelling visit_cast gives a CastExpression: `((char) 125)`
                write_narrow_cast(lit->narrow);
                w_->Write(std::to_string(lit->raw));
                w_->Write(")");
                break;
        }
        return true;
    }

    void write_narrow_cast(char narrow) {
        w_->Write(narrow == 'C' ? "((char) "
                  : narrow == 'B' ? "((byte) " : "((short) ");
    }

    // The operand at a position of type `target`: a constant spelled by
    // `ConstantAt`, a cast by `CastAt`, a boolean / int conversion by
    // `BoolConversionAt` (dexllm#101), anything else as it is.
    void emit_at(ConstContext ctx, std::string_view target, IRForm* operand) {
        if (emit_const_at(ctx, target, operand)) return;
        if (CastAt(target, operand)) {
            w_->Write("((");
            w_->Write(GetType(std::string(target)));
            w_->Write(") ");
            visit_ins(operand);
            w_->Write(")");
            return;
        }
        const auto conv = BoolConversionAt(target, operand);
        // `cond ? 1 : 0` is an `int`, which no byte / short / char takes
        const char narrow = conv == BoolConversion::ToInt ? target[0] : 'I';
        const bool cast = narrow == 'B' || narrow == 'S' || narrow == 'C';
        if (cast) write_narrow_cast(narrow);
        if (conv != BoolConversion::None) w_->Write("(");
        visit_ins(operand);
        if (conv == BoolConversion::ToInt) w_->Write(cast ? " ? 1 : 0))" : " ? 1 : 0)");
        if (conv == BoolConversion::ToBool) w_->Write(" != 0)");
    }
    // An array that is read, written or measured: `((int[]) v)[0]`.
    void emit_array(IRForm* array, std::string_view array_use) {
        if (CastAt(array_use, array))
            emit_at(ConstContext::Value, array_use, array);
        else
            visit_ins(array);
    }
    // An array index, an array size and a switch operand are `int` positions.
    void emit_int(IRForm* operand) {
        emit_at(ConstContext::Operand, "I", operand);
    }

    void visit_binary_expression(std::string_view op, std::string_view etype,
                                  IRForm* arg1, IRForm* arg2) override {
        // dexllm#94: a 0/1 operand of a bitwise op the dataflow typed `Z` is
        // `false`/`true` (`flag |= cond` starts from `0 | …`, d8's `!b` is
        // `b ^ 1`); `boolean | int` does not compile. Same rule as the AST.
        auto operand = [&](IRForm* a) {
            if (auto b = BitwiseBoolConstant(op, etype, a)) {
                w_->Write(*b ? "true" : "false");
                return;
            }
            emit_at(ConstContext::Operand, etype, a);
        };
        w_->Write("(");
        operand(arg1);
        w_->Write(" ");
        w_->Write(op);
        w_->Write(" ");
        operand(arg2);
        w_->Write(")");
    }
    // dexllm#92: the operand goes through `ConstantAt` like every other typed
    // position — a `const-wide` read as a double here is `1.0`, not the long
    // `4607182418800017408L` (which javac accepts with the wrong value).
    void visit_unary_expression(std::string_view op, std::string_view operand_type,
                                IRForm* arg) override {
        w_->Write("(");
        w_->Write(op);
        w_->Write(" ");
        emit_at(ConstContext::Operand, operand_type, arg);
        w_->Write(")");
    }
    void visit_cast(std::string_view op, std::string_view operand_type,
                    IRForm* arg) override {
        w_->Write("(");
        w_->Write(op);
        w_->Write(" ");
        emit_at(ConstContext::Operand, operand_type, arg);
        w_->Write(")");
    }
    void visit_cond_expression(std::string_view op, std::string_view etype,
                                IRForm* arg1, IRForm* arg2) override {
        if (op == Op::CMP || op == Op::CMPG) {
            // Beyond-DAD (dexllm#95): no Java operator is `cmp`. A NaN is
            // neither side of the first test nor equal, so it ends in the last
            // arm: -1 for cmpl, 1 for cmpg.
            const bool g = op == Op::CMPG;
            w_->Write("(");
            visit_cond_expression(g ? Op::LOWER : Op::GREATER, etype, arg1, arg2);
            w_->Write(g ? " ? -1 : (" : " ? 1 : (");
            visit_cond_expression(Op::EQUAL, etype, arg1, arg2);
            w_->Write(g ? " ? 0 : 1))" : " ? 0 : -1))");
            return;
        }
        const std::string pt = ComparedPositionType(op, etype, arg1, arg2);
        const auto ctx = pt == "Z" ? ConstContext::Value : ConstContext::Operand;
        emit_at(ctx, pt, arg1);
        w_->Write(" ");
        w_->Write(op);
        w_->Write(" ");
        emit_at(ctx, pt, arg2);
    }
    void visit_condz_expression(std::string_view op, IRForm* arg) override {
        // DAD writer.py:727-730 — if condz wraps a BinaryCompExpression (long
        // cmp / float cmpl,g / double cmpl,g), swap its op to the actual
        // comparison operator (==, !=, <, >, etc.) and emit `a OP b` instead
        // of the meaningless `(cmp a b) OP 0`. Required to produce valid
        // Java (the literal `cmp` operator doesn't exist in Java).
        if (auto* bce = dynamic_cast<BinaryCompExpression*>(arg)) {
            bce->set_op(op);
            visit_ins(arg);
            return;
        }
        if (!arg) return;
        std::string atype = arg->get_type();
        if (atype == "Z" && op != Op::EQUAL && op != Op::NEQUAL) {
            // `if-lez` of a boolean asks about the NUMBER (dexllm#101)
            emit_int(arg);
            w_->Write(" ");
            w_->Write(op);
            w_->Write(" 0");
        } else if (atype == "Z") {
            if (op == Op::EQUAL) w_->Write("!");
            visit_ins(arg);
        } else {
            visit_ins(arg);
            if (!atype.empty() && std::string("VBSCIJFD").find(atype[0]) != std::string::npos) {
                w_->Write(" ");
                w_->Write(op);
                w_->Write(" 0");
            } else {
                w_->Write(" ");
                w_->Write(op);
                w_->Write(" null");
            }
        }
    }
    void visit_get_instance(IRForm* arg, std::string_view name,
                            std::string_view /*ftype*/,
                            std::string_view owner) override {
        // dexllm#129 — inside an inlined anonymous body, a captured value.
        if (const std::string* t = CapturedFieldText(
                w_->snap_->meta.cls_name, owner, name,
                dynamic_cast<ThisParam*>(arg) != nullptr)) {
            w_->Write(*t);
            return;
        }
        emit_base_maybe_cast(arg, owner);  // `((Owner) v).field` for Object v
        w_->Write(".");
        w_->Write(name);
    }
    void visit_get_static(std::string_view cls, std::string_view name) override {
        w_->Write(cls);
        w_->Write(".");
        w_->Write(name);
    }

private:
    // Helpers ported from DAD writer.py.

    void end_ins_or_noop() { if (!w_->skip_) w_->EndIns(); }

    void write_ind_visit_end(IRForm* lhs, std::string_view sep, IRForm* rhs = nullptr,
                             ConstContext ctx = ConstContext::Operand) {
        w_->WriteIndent();
        visit_ins(lhs);
        w_->Write(sep);
        // `double v = <raw-bits int const>` → `double v = 0.5`: the lhs type is
        // the position's type (dexllm#102 — and in a Value context `boolean v =
        // true`, `Foo v = null`).
        if (rhs) emit_at(ctx, lhs ? lhs->get_type() : std::string(), rhs);
        w_->EndIns();
    }

    // DAD: writer.py:136 write_inplace_if_possible — recognize x = x op y patterns.
    void write_inplace_if_possible(IRForm* lhs, IRForm* rhs) {
        auto* bin = dynamic_cast<BinaryExpression*>(rhs);
        if (bin && !dynamic_cast<BinaryCompExpression*>(bin)) {
            IRForm* arg1 = MapGet(bin, bin->arg1_id());
            IRForm* arg2 = MapGet(bin, bin->arg2_id());
            // `flag |= mask` has no compound spelling when the result needs a
            // conversion back (dexllm#101)
            if (arg1 == lhs && lhs &&
                BoolConversionAt(lhs->get_type(), bin) == BoolConversion::None) {
                // post-inc/dec for ±1
                if (StepsByOne(bin->op(), bin->get_type(), arg2)) {
                    write_ind_visit_end(lhs, std::string(bin->op()) + bin->op());
                    return;
                }
                // compound: lhs OP= arg2
                w_->WriteIndent();
                visit_ins(lhs);
                w_->Write(" ");
                w_->Write(bin->op());
                w_->Write("= ");
                // the binary op's own type is the F/D context for arg2 (a
                // raw-bits int const in a double/float compound assign, e.g.
                // `p2 *= 2.0`). dexllm#94: a 0/1 operand of a bitwise op the
                // dataflow typed `Z` is `true`/`false` here too (`v ^= true`),
                // as in visit_binary_expression and the AST.
                if (auto b = BitwiseBoolConstant(bin->op(), bin->get_type(), arg2))
                    w_->Write(*b ? "true" : "false");
                else emit_at(ConstContext::Operand, bin->get_type(), arg2);
                w_->EndIns();
                return;
            }
        }
        // Beyond-DAD: the lhs's type is the position's type for an untyped
        // integer constant — `Foo v = null` (a Dalvik 0 in an object register),
        // `boolean v = true` (a Z register holds only 0/1), `double v = 0.5`
        // (raw bits). One rule for every position: `ConstantAt` (dexllm#102),
        // which the AST's typed_rhs_expr shares. Surfaces where a type pass has
        // correctly typed the lhs (FixInitResultTypes, the cascade, dexllm#86 /
        // #94) and DAD emitted `= 0`. A ThisParam lhs is NOT a local: `this = 0`
        // is the pre-existing DAD this-slot-reuse corruption (assignment to
        // `this`, already invalid) — kept DAD-faithful (Operand context: F/D
        // only) rather than silently diverging to `this = null`.
        write_ind_visit_end(lhs, " = ", rhs,
                            (lhs && !dynamic_cast<ThisParam*>(lhs))
                                ? ConstContext::Value : ConstContext::Operand);
    }

    static IRForm* MapGet(const IRForm* owner, const std::string& key) {
        if (!owner) return nullptr;
        auto it = owner->var_map.find(key);
        return it == owner->var_map.end() ? nullptr : it->second.get();
    }

    Writer* w_;
public:
    bool constructor_ = false;
    // dexllm#132: the clause's catch types when its handler catches several
    // (CatchBlock::catch_alternatives), set by WriteTry for the one visit of
    // that clause's move-exception.
    const std::vector<std::string>* catch_alts_ = nullptr;
};

// ============================================================================
// Writer public API
// ============================================================================

Writer::Writer(const MethodSnapshot* snap, const Graph* graph)
    : snap_(snap), graph_(graph) {}

void Writer::WriteIndent() {
    // DAD: writer.py:77 write_ind — if skip is set, consume it and emit no
    // indent (the skip flag was set by a prior visit that elided itself).
    if (skip_) { skip_ = false; return; }
    Write(Space());
}

std::string Writer::JavaType(std::string_view desc) { return GetType(desc); }

IRForm* Writer::MapGet(const IRForm* owner, const std::string& key) {
    if (!owner) return nullptr;
    auto it = owner->var_map.find(key);
    return it == owner->var_map.end() ? nullptr : it->second.get();
}

void Writer::WriteMethod() {
    if (!snap_) return;
    const MethodMeta& m = snap_->meta;

    std::vector<std::string> mods;
    is_constructor_ = false;
    for (const auto& a : m.access) {
        if (a == "constructor") { is_constructor_ = true; continue; }
        mods.push_back(a);
    }
    // Beyond-DAD: a <clinit> is a static initializer, not a callable method.
    // DAD (writer.py:167) sees its ACC_CONSTRUCTOR flag and emits
    // `static <ClassName>()` — invalid Java. Emit a `static { }` block instead:
    // the modifiers (just `static`) with NO name, return type, or parameters.
    // The trailing `return;` is separately suppressed in visit_return_void
    // (`return` is a compile error inside an initializer, JLS §8.7). No
    // *DADFaithful sibling — parity suites don't assert method signatures
    // (return-literal / catch-clamp precedent).
    is_clinit_ = (m.name == "<clinit>");
    Write("\n");
    Write(Space());
    if (is_clinit_) {
        // A static initializer block is exactly `static { }` — it takes NO
        // access modifier. A <clinit> may carry ACC_PUBLIC/etc. in dex (obfuscated
        // dex does), but `public static { }` is invalid Java, so emit only the
        // `static` keyword and drop any other modifier.
        Write("static");
    } else {
        if (!mods.empty()) {
            for (size_t i = 0; i < mods.size(); ++i) {
                if (i > 0) Write(" ");
                Write(mods[i]);
            }
            Write(" ");
        }
        if (is_constructor_) {
            // dexllm#128 — inside its outer class a member's constructor
            // takes the member's simple name, as its header does.
            const std::string_view nested_name = ConstructorNameFor(m.cls_name);
            std::string cls_desc(StripClassDesc(m.cls_name));
            auto slash = cls_desc.rfind('/');
            if (!nested_name.empty()) {
                Write(std::string(nested_name));
            } else {
                Write(slash == std::string::npos ? cls_desc
                                                 : cls_desc.substr(slash + 1));
            }
        } else {
            Write(JavaType(m.ret_type));
            Write(" ");
            Write(m.name);
        }
        Write("(");
        bool is_static = std::find(m.access.begin(), m.access.end(), "static")
                         != m.access.end();
        // Parse the proto independently — meta.params_type is already built from
        // ParseParamsType so we could reuse it, but doing the parse here keeps
        // Writer self-contained and unaffected if a future refactor changes
        // meta.params_type semantics.
        auto parsed_params = ParseParamsType(m.proto);
        if (!parsed_params.empty()) {
            int start = static_cast<int>(snap_->registers_size)
                      - static_cast<int>(snap_->ins_size);
            if (!is_static) ++start;  // skip 'this' register
            int num_param = 0;
            for (size_t i = 0; i < parsed_params.size(); ++i) {
                if (i > 0) Write(", ");
                int reg = start + num_param;
                Write(JavaType(parsed_params[i]));
                Write(" p" + std::to_string(reg));
                NoteWrittenName(m.cls_name, "p" + std::to_string(reg));  // dexllm#129
                num_param += static_cast<int>(GetTypeSize(parsed_params[i]));
            }
        }
        Write(")");
    }

    if (!graph_ || !graph_->entry) {
        // A `<clinit>` reaching here has emitted the bare `static` keyword, and
        // `static;` is not Java. With no instruction nothing executes, so the
        // empty initializer block is both valid AND true — the one shape where
        // `{ }` is not the fabrication the marker exists to refuse (adversarial
        // review of dexllm#73). Scoped to the no-instruction case so the
        // pre-existing rendering of a code-less `<clinit>` is untouched.
        Write(is_clinit_ && snap_ && snap_->code_without_instructions
                  ? " { }"
                  : ";");
        // beyond-DAD (dexllm#73): a method whose code item carries no decodable
        // instruction has no body to emit, and the signature-only form it shares
        // with abstract/native says so only by the ABSENCE of a modifier. State
        // the refusal instead — the same "say that you could not render it"
        // choice dexllm#64 made for an unrenderable static initializer. A line
        // comment, and the text is fixed (no attacker-controlled bytes reach it).
        if (snap_ && snap_->code_without_instructions) Write("  // no instructions");
        Write("\n");
        return;
    }
    // beyond-DAD (dexllm#75): the code item opens with a payload, so the body
    // below starts at the first DECODABLE instruction rather than at byte offset
    // 0, where a VM would start — a REINTERPRETATION of a method that cannot
    // execute as written. State it instead of leaving it to be inferred, the
    // same "say what you could not do straight" choice dexllm#73 made for
    // `// no instructions` and dexllm#64 for `// = ...`. Fixed text (no
    // attacker-controlled bytes reach it), and the AST carries the identical
    // string in its `comments` array so the two emitters agree. Emitted HERE
    // rather than beside the signature-only marker above so it can never land
    // between the signature and that path's `;`. It is unreachable there in any
    // case: the two flags are mutually exclusive (that one needs an EMPTY
    // ins_storage, this one a non-empty front()).
    if (snap_ && snap_->entry_not_at_offset_zero) {
        Write("  // entry is not at offset 0");
    }
    // beyond-DAD (dexllm#77): a block is ENTERED at an offset that is not an
    // instruction — a target pointing into payload data or into the tail of a
    // multi-unit instruction — so the block is read from the first instruction
    // at or after it, and falls through when it holds none. Same "say what you
    // could not do straight" rule as the marker above, and the AST carries the
    // identical string. The two are independent, so a method can carry both;
    // each ends the DECLARATION line, never a body statement.
    if (graph_ && graph_->control_enters_non_instruction) {
        Write("  // control enters at a non-instruction offset");
    }
    // beyond-DAD (dexllm#142): no layout of the body says what the bytecode runs.
    const auto plan = PlanRegions(*graph_);
    if (!plan->matches) Write("  // control flow differs from the bytecode");
    Write("\n");
    Write(Space());
    Write("{\n");
    IncIndent();
    WriteRegion(*plan);
    DecIndent();
    Write(Space());
    Write("}\n");
}

// DAD: writer.py:357 visit_short_circuit_condition.
void Writer::WriteTest(const Test& t) {
    if (!t.right) {
        EmitExpr(t.leaf.get());
        return;
    }
    Write("(");
    WriteTest(*t.left);
    Write(t.isand ? ") && (" : ") || (");
    WriteTest(*t.right);
    Write(")");
}

void Writer::WriteBlock(const Region& r) {
    IncIndent();
    WriteRegion(r);
    DecIndent();
}

// Renders the statement tree PlanRegions decided on (region.h).
void Writer::WriteRegion(const Region& r) {
    switch (r.kind) {
        case Region::Kind::Seq:
            for (const auto& k : r.kids) WriteRegion(*k);
            return;
        case Region::Kind::Decl:
            WriterImpl(this).visit_decl(r.var);
            return;
        case Region::Kind::Stmts:
            tail_pos_ = r.tail;
            for (const auto& ins : r.ins) VisitIns(ins);
            return;
        case Region::Kind::Jump:
            WriteIndent(); Write(r.text); EndIns();
            return;
        case Region::Kind::If:     WriteIf(r); return;
        case Region::Kind::Loop:   WriteLoop(r); return;
        case Region::Kind::Block:
            WriteIndent(); Write(r.label + ": {\n");
            WriteBlock(*r.kids[0]);
            WriteIndent(); Write("}\n");
            return;
        case Region::Kind::Switch: WriteSwitch(r); return;
        case Region::Kind::Try:    WriteTry(r); return;
    }
}

void Writer::WriteIf(const Region& r) {
    // D-3 — map the `if (…)` header line once: every form below opens its
    // header on the current line.
    RecordLine(r.test->ReprIns());
    if (r.same_target) {
        // DAD writer.py:285-306
        WriteIndent();
        Write("// Both branches of the condition point to the same code.\n");
        WriteIndent(); Write("// if (");
        WriteTest(*r.test);
        Write(") {\n");
        WriteBlock(*r.kids[0]);
        WriteIndent(); Write("// }\n");
        return;
    }
    WriteIndent(); Write("if (");
    WriteTest(*r.test);
    Write(") {\n");
    WriteBlock(*r.kids[0]);
    const Region* other = r.kids.size() > 1 ? r.kids[1].get() : nullptr;
    if (other && !r.exit_form && !r.no_else) {
        WriteIndent(); Write("} else {\n");
        WriteBlock(*other);
    }
    WriteIndent(); Write("}\n");
    if (r.exit_form) WriteRegion(*other);
}

void Writer::WriteLoop(const Region& r) {
    // D-3 — pretest `while (cond)` line
    if (r.loop == Region::LoopKind::Pretest) RecordLine(r.test->ReprIns());
    WriteIndent();
    if (!r.label.empty()) Write(r.label + ": ");
    switch (r.loop) {
        case Region::LoopKind::Pretest:
            Write("while (");
            WriteTest(*r.test);
            Write(") {\n");
            break;
        // DAD writer.py:254 / writer.py:269 write `while(true)` and `} while(`
        // WITHOUT the pretest form's space — match them exactly.
        case Region::LoopKind::Endless:  Write("while(true) {\n"); break;
        case Region::LoopKind::Posttest: Write("do {\n"); break;
    }
    WriteBlock(*r.kids[0]);
    if (r.loop == Region::LoopKind::Posttest) {
        // D-3 — posttest `} while(latch)` line ↔ latch's dex offset.
        RecordLine(r.test->ReprIns());
        WriteIndent(); Write("} while(");
        WriteTest(*r.test);
        Write(");\n");
    } else {
        WriteIndent(); Write("}\n");
    }
}

void Writer::WriteSwitch(const Region& r) {
    if (!r.ins.empty()) RecordLine(r.ins.back().get());  // D-3 — `switch (x)` line
    WriteIndent();
    if (!r.label.empty()) Write(r.label + ": ");
    Write("switch (");
    if (!r.ins.empty()) EmitExpr(r.ins.back().get());
    Write(") {\n");
    IncIndent();
    for (size_t i = 0; i < r.cases.size(); ++i) {
        for (int64_t k : r.cases[i].keys) {
            WriteIndent(); Write("case " + std::to_string(k) + ":\n");
        }
        if (r.cases[i].is_default) {
            WriteIndent(); Write("default:\n");
        }
        WriteBlock(*r.kids[i]);
    }
    DecIndent();
    WriteIndent(); Write("}\n");
}

void Writer::WriteTry(const Region& r) {
    WriteIndent(); Write("try {\n");
    WriteBlock(*r.kids[0]);
    WriteIndent(); Write("}");
    for (size_t i = 0; i < r.catches.size(); ++i) {
        const CatchBlock* catch_block = r.catches[i];
        Write(" catch (");
        // DAD basic_blocks.py:302 visit_exception — if `exception_ins` is set
        // (a MoveExceptionExpression bound to a Variable), visit it so the
        // catch variable is declared as `Type vN`; otherwise write the raw
        // type string.
        if (catch_block->exception_ins) {
            WriterImpl wi(this); wi.constructor_ = is_constructor_;
            wi.catch_alts_ = &catch_block->catch_alternatives;
            catch_block->exception_ins->Accept(wi);
        } else if (catch_block->catch_alternatives.size() > 1) {
            Write(MultiCatchText(catch_block->catch_alternatives));  // dexllm#132
            Write(" _");
        } else {
            Write(JavaType(UnboundCatchType(*catch_block)));
            Write(" _");
        }
        Write(") {\n");
        WriteBlock(*r.kids[i + 1]);
        WriteIndent(); Write("}");
    }
    Write("\n");
}

void Writer::VisitIns(const IRFormPtr& ins) {
    if (!ins) return;
    IRForm* op = ins.get();
    if (dynamic_cast<NopExpression*>(op)) return;
    // D-3 — map this statement's line, but ONLY if it emits a REAL statement.
    // An elided implicit super()/this() is an AssignExpression whose suppressed
    // invoke sets skip_ and omits the trailing `;`: it still writes the line
    // indent (so the buffer grows) yet contributes no statement, and the next
    // real statement reuses that indent on the same line. Recording its offset
    // (0) would then claim that line via first-anchor-wins and stamp the wrong
    // offset. Record iff the buffer grew AND the statement wasn't elided
    // (skip_ is set by the elision and not yet consumed by the next
    // WriteIndent). Mirrors the AST path, where ins_to_stmt returns null for
    // the elided super and add_off no-ops.
    const uint32_t line_at_start = current_line_;
    const auto pos_before = buffer_.size();
    WriterImpl wi(this);
    wi.constructor_ = is_constructor_;
    op->Accept(wi);
    if (buffer_.size() != pos_before && !skip_)
        RecordLineAt(line_at_start, op);
}

void Writer::EmitExpr(IRForm* op) {
    if (!op) return;
    WriterImpl wi(this);
    wi.constructor_ = is_constructor_;
    op->Accept(wi);
}

}  // namespace dexkit::dad
