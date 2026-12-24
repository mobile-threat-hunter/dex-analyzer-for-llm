// dex_code_source.h — pure interface between DexKit (data source) and
// DexKit-DAD (decompiler). The decompiler holds an `IDexCodeSource&` and
// queries only via the methods declared here. Implementations (production
// `DexItemCodeSource` in core_ext, `MockCodeSource` in tests) bridge to the
// underlying dex parser.
//
// LIFETIME CONTRACT: any `std::string_view` returned by this interface MUST
// remain valid for the lifetime of the implementation object. In production
// (`DexItemCodeSource`) views point into DexItem's string tables which live
// for the DexKit process lifetime — strictly longer than any MethodSnapshot.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "util.h"  // MemberClassInfo (dexllm#127)

// Forward-declare slicer's dex::Code to avoid pulling its full header into
// the public interface. Implementations include the real header.
namespace dex { struct Code; }

namespace dexkit::dad {

class IDexCodeSource {
public:
    virtual ~IDexCodeSource() = default;

    // ─── Method metadata ─────────────────────────────────────────────────
    virtual uint32_t           GetMethodAccessFlags(uint16_t dex_id,
                                                    uint32_t method_idx) = 0;
    // Smali descriptor: "Lcom/X;"
    virtual std::string_view   GetMethodClassName(uint16_t dex_id,
                                                  uint32_t method_idx) = 0;
    virtual std::string_view   GetMethodName(uint16_t dex_id,
                                             uint32_t method_idx) = 0;
    // Raw proto: "(IL...)V" — caller splits return type internally.
    virtual std::string        GetMethodProto(uint16_t dex_id,
                                              uint32_t method_idx) = 0;

    // ─── Code item ───────────────────────────────────────────────────────
    // Returns nullptr if method has no code (native / abstract).
    virtual const dex::Code*   GetMethodCode(uint16_t dex_id,
                                             uint32_t method_idx) = 0;

    // Absolute [begin, end) of the mmap'd dex image backing `dex_id`. Used to
    // bound raw reads (exception tables) against malformed/crafted input. The
    // default {nullptr, nullptr} means "bounds unknown" (callers fall back to a
    // conservative local cap). Production/test sources override this.
    virtual std::pair<const uint8_t*, const uint8_t*>
    GetDexImageRange(uint16_t /*dex_id*/) { return {nullptr, nullptr}; }

    // ─── Class hierarchy (for sound type inference) ──────────────────────
    // The superclass of `desc` and then the interfaces it lists, or nullopt for
    // a class this source knows nothing about. `Ljava/lang/Object;` has none.
    // The default knows no class, so every caller must have an answer for
    // nullopt that is safe.
    virtual std::optional<std::vector<std::string>>
    DirectSupertypes(std::string_view /*desc*/) { return std::nullopt; }

    // True iff `sub` is `super` or a subtype of it. False can also mean that a
    // class on the way is unknown, so a caller must be right to do nothing.
    bool IsAssignable(std::string_view sub, std::string_view super) {
        if (sub == super) return true;
        const auto is_ref = [](std::string_view t) {
            return !t.empty() && (t.front() == 'L' || t.front() == '[');
        };
        if (!is_ref(sub) || !is_ref(super)) return false;
        if (super == "Ljava/lang/Object;") return true;
        std::set<std::string> seen{std::string(sub)};
        std::vector<std::string> todo{std::string(sub)};
        while (!todo.empty()) {
            const std::string cur = std::move(todo.back());
            todo.pop_back();
            auto supers = DirectSupertypes(cur);
            if (!supers) continue;
            for (auto& s : *supers) {
                if (s == super) return true;
                if (seen.insert(s).second) todo.push_back(std::move(s));
            }
        }
        return false;
    }

    // dexllm#125 — is the field `cls->name:type` one whose value no call or
    // store can change outside its own class's `<init>` / `<clinit>`? True for a
    // field a loaded dex declares FINAL that no OTHER method of its class
    // writes (ART lets any method of the declaring class write the class's own
    // final field, so ACC_FINAL alone is not enough). RegisterPropagation may
    // then move its read past a call. Defaulted to false — "unknown", which
    // keeps every read ordered — so a source without access flags (the test
    // Mock) stays conservative.
    virtual bool IsStableFinalField(std::string_view /*cls*/,
                                    std::string_view /*name*/,
                                    std::string_view /*type*/) {
        return false;
    }

    // dexllm#127 — the nesting of `class_descriptor` (see MemberClassInfo):
    // whether it is declared inside the class its descriptor names before the
    // last `$`, and its simple name when it is a PROVEN member
    // (`Lpkg/Outer$Inner;` -> "Inner"). The Java view spells a proven member
    // with `.`; everything unproven keeps its `$`. Defaulted to "unknown, not
    // nested" so a source with no annotations (the test Mock) renders every
    // `$` as written, which is what every source did before.
    virtual MemberClassInfo MemberClass(std::string_view /*class_descriptor*/) {
        return {};
    }

    // dexllm#128 — the member classes `outer` declares that a loaded dex can
    // render inside it: listed by `outer` itself and proven by the member's
    // own annotations to be `outer$name`, in the order `outer` lists them.
    // `access_flags` are the member's SOURCE modifiers (static / private /
    // protected survive there, not in its class_def). Defaulted to none, so a
    // source with no annotations (the test Mock) nests nothing.
    virtual std::vector<NestedMember> NestedMemberClasses(std::string_view /*outer*/) {
        return {};
    }

    // dexllm#129 — the class as an ANONYMOUS class the text emitters render at
    // its one construction site, or nullopt to render it as before (a
    // separate class, constructed by name). Eligible when its annotations say
    // anonymous (InnerClass name null), it names one base type, its one
    // constructor only stores parameters into its own fields and passes
    // parameters to one superclass constructor, and exactly one method of its
    // enclosing class constructs it. Defaulted to none (the test Mock).
    virtual std::optional<AnonymousClassInfo> AnonymousClass(std::string_view /*desc*/) {
        return std::nullopt;
    }

    // ─── Const-pool resolution (string_views point into source's tables) ─
    // dexllm#60: one proto by PROTO index, as "(params)Ret". Distinct from
    // GetMethodProto, which takes a METHOD index — invoke-polymorphic's second
    // operand names a proto directly. Defaulted (like IsAssignable) so a source
    // that cannot resolve protos keeps working: an empty result makes the IR fall
    // back to the method's own descriptor, which for a polymorphic call loses BOTH
    // the argument grouping and the result type (`MethodHandle.invoke` declares
    // one Object parameter returning Object). That is what every source did before
    // dexllm#60, and on a loadable dex the production adapter always resolves —
    // VerifyInsns bounds the proto operand, so the fallback is reachable only from
    // a source that does not override this.
    virtual std::string_view   GetProto(uint16_t /*dex_id*/, uint32_t /*proto_idx*/) {
        return {};
    }

    // dexllm#67 — one BOOTSTRAP ARGUMENT of a call site, as a TYPED value
    // rather than rendered text, so the IR builder turns each into the same
    // `Constant` the text Writer and the AST both read. The dex spec admits
    // exactly these kinds in a call_site's encoded_array; anything else makes
    // the whole call site unresolved (see `CallSiteInfo::ok`).
    struct CallSiteArg {
        // No NULL: the dex spec does not admit one as a bootstrap argument, and
        // the enum being exactly the renderable kinds is what makes the IR
        // builder's switch exhaustive by construction rather than by review.
        enum class Kind : uint8_t {
            Int, Long, Float, Double, Bool, String, Class, Proto, Handle
        };
        Kind kind = Kind::Int;
        int64_t     ival = 0;   // Int/Long/Bool; Handle: the method_handle_type
        double      dval = 0.0; // Float/Double (decoded, NOT raw IEEE bits)
        std::string text;       // String: the value. Class: the type DESCRIPTOR.
                                // Proto: "(params)Ret". Handle: owner descriptor.
        std::string member;     // Handle only: the field or method NAME.
        std::string sig;        // Handle only: the member's proto (a method) or
                                // type descriptor (a field).
        // The RENDERING of a handle (`Cls::name`) is the IR builder's decision,
        // not the source's — the source reports what the dex says and no more.
    };

    // dexllm#67 — a resolved `call_site_ids[N]` entry. ART's
    // `CheckInterCallSiteIdItem` specifies the shape and doubles as the
    // definition: element 0 is the BOOTSTRAP method handle, element 1 the
    // target NAME, element 2 the call-site METHOD TYPE, and the rest are the
    // bootstrap's extra arguments.
    //
    // `ok == false` means the entry could not be resolved — a malformed or
    // crafted call site, or a bootstrap argument of a kind that has no faithful
    // Java literal. The IR then emits nothing for the instruction, which is
    // exactly what every source did before dexllm#67.
    struct CallSiteInfo {
        bool ok = false;
        std::array<std::string, 3> bootstrap{};  // (cls, name, proto), Smali form
        std::string name;                        // target name (element 1)
        std::string proto;                       // call type (element 2)
        std::vector<CallSiteArg> args;           // bootstrap args (element 3..)
    };

    // dexllm#67 — resolve one call site by `call_site_ids` index. Defaulted
    // (like `GetProto`) so a source that cannot read the section keeps working:
    // an unresolved entry leaves `invoke-custom` unmodelled, the pre-dexllm#67
    // behaviour. Everything the implementation reads is UNVERIFIED — the
    // structural verifier bounds the section's extent but not its contents (ART's
    // `CheckInterCallSiteIdItem` is not ported) — so the implementation MUST
    // bound every offset and index itself.
    virtual CallSiteInfo GetCallSite(uint16_t /*dex_id*/,
                                     uint32_t /*call_site_idx*/) {
        return {};
    }

    virtual std::string_view   GetString(uint16_t dex_id, uint32_t idx) = 0;
    virtual std::string_view   GetTypeName(uint16_t dex_id, uint32_t idx) = 0;
    // Returns (class_descriptor, name, proto). Class is in Smali form
    // ("Lcom/X;"), proto is the full descriptor "(I)V".
    virtual std::array<std::string_view, 3>
                               GetMethodRefTriple(uint16_t dex_id,
                                                  uint32_t method_idx) = 0;
    // Returns (class_descriptor, name, type).
    virtual std::array<std::string_view, 3>
                               GetFieldRefTriple(uint16_t dex_id,
                                                 uint32_t field_idx) = 0;

    // ─── Lookup helpers (Decompiler façade) ─────────────────────────────
    struct MethodLocator { uint16_t dex_id; uint32_t method_idx; };
    // Resolve "Lcom/X;->name(proto)Ret" to (dex_id, method_idx).
    // Default returns nullopt (override in production source).
    virtual std::optional<MethodLocator>
    LocateMethod(std::string_view /*descriptor*/) { return std::nullopt; }
    // Enumerate all methods of a class. Default returns empty.
    virtual std::vector<MethodLocator>
    LocateClassMethods(std::string_view /*class_descriptor*/) { return {}; }

    // ─── Class metadata (for DvClass-style full-class decompile) ────────
    // DAD: decompile.py:258 DvClass.__init__ — supplies package, access,
    // superclass, interfaces, field list at class header emission time.
    struct ClassInfo {
        uint16_t                      dex_id = 0;
        uint32_t                      type_idx = 0;
        uint32_t                      access_flags = 0;     // raw dex access
        std::string_view              superclass;           // Smali "Ljava/lang/Object;" or empty
        std::vector<std::string_view> interfaces;           // Smali descriptors
        std::vector<uint32_t>         field_ids;            // per-class field_idxs
        // Parallel to field_ids — pre-rendered initializer RHS for static
        // fields that have an EncodedValue in static_values_off (e.g. "2",
        // "\"foo\"", "0x2a"). Always same size as field_ids; non-static fields
        // stay empty. Empty means "no Java EXPRESSION here", which since
        // dexllm#64 is NOT the same as "no initializer" — see
        // field_init_comments below, and check both before concluding a field
        // has no value.
        std::vector<std::string>      field_init_texts;
        // Parallel to field_ids, and DISJOINT from field_init_texts: the value
        // of an initializer that has no Java EXPRESSION form (dexllm#64 — a
        // METHOD_HANDLE, a METHOD, an ANNOTATION, or an array containing one).
        // Rendered as a trailing `// = …` comment, so `Type name;` never means
        // both "no initializer" and "an initializer we could not spell". Empty
        // for every field whose value IS expressible, and for fields with no
        // value at all.
        std::vector<std::string>      field_init_comments;
    };
    // Default returns nullopt — override in production source.
    virtual std::optional<ClassInfo>
    GetClassInfo(std::string_view /*class_descriptor*/) { return std::nullopt; }

    // ─── Field metadata (for class field declaration emit) ──────────────
    // DAD: decompile.py:354 DvClass.get_source — needs name + type + access
    // + optional initializer. init_text is the already-rendered RHS of the
    // declaration (`"foo"`, `42`, `0x2a`, `null`, …) or empty if no
    // EncodedValue / unsupported value type.
    struct FieldInfo {
        std::string_view name;
        std::string_view type;          // Smali descriptor "Ljava/lang/String;" / "I" / …
        uint32_t         access_flags = 0;
        std::string      init_text;     // empty when no compile-time initializer
    };
    virtual FieldInfo GetFieldInfo(uint16_t /*dex_id*/, uint32_t /*field_idx*/) {
        return {};
    }
};

}  // namespace dexkit::dad
