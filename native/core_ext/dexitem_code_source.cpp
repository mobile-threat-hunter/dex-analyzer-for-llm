// dexitem_code_source.cpp — IDexCodeSource implementation over DexKit.

#include "dexitem_code_source.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include "dex_item.h"
#include "mmap.h"  // dexkit::MemMap (GetDexImageRange bounds)
#include "slicer/dex_format.h"
#include "slicer/reader.h"
#include "utils/opcode_util.h"  // GetBytecodeWidth (dexllm#125 final-write scan)
#include "util.h"    // dad::GetType — TYPE/ENUM EncodedValue rendering
#include "writer.h"  // dad::EscapeJavaString — STRING EncodedValue (dexllm#83)

namespace dexkit::ext {

namespace {

// Mirrors core_ext/dexkit_ext.cpp:BuildProtoDescriptor — produces the
// "(args)Ret" raw descriptor for a proto id.
std::string BuildProto(const dexkit::DexItem& item,
                       const dex::ProtoId& proto_id) {
    const auto& type_names = item.GetTypeNames();
    const auto& reader = item.GetReader();
    // Indices come from the (possibly corrupt) proto/type tables — bound every
    // type-name lookup against the table size to avoid an OOB vector read.
    auto type_name = [&](uint32_t idx) -> std::string_view {
        return idx < type_names.size() ? type_names[idx] : std::string_view{};
    };
    std::string out;
    out += '(';
    if (proto_id.parameters_off != 0) {
        const auto* type_list =
            reader.dataPtr<dex::TypeList>(proto_id.parameters_off);
        if (type_list != nullptr) {
            uint32_t n = type_list->size;
            // `size` is read from the image; clamp so list[n] can't run off the
            // mmap on a corrupt parameters_off / size.
            if (auto* img = item.GetImage()) {
                const auto* img_end =
                    reinterpret_cast<const uint8_t*>(img->data()) + img->len();
                const auto* list0 =
                    reinterpret_cast<const uint8_t*>(type_list->list);
                size_t maxn = list0 <= img_end
                                  ? static_cast<size_t>(img_end - list0) /
                                        sizeof(type_list->list[0])
                                  : 0;
                if (n > maxn) n = static_cast<uint32_t>(maxn);
            }
            for (uint32_t i = 0; i < n; ++i) {
                out += std::string(type_name(type_list->list[i].type_idx));
            }
        }
    }
    out += ')';
    out += std::string(type_name(proto_id.return_type_idx));
    return out;
}

DexItem* SafeGetDexItem(dexkit::DexKit& core, uint16_t dex_id) {
    if (dex_id >= core.GetDexNum()) return nullptr;
    return core.GetDexItem(dex_id);
}

// PRECONDITION: every DexItem reaching this adapter was structurally validated
// at load by dexkit::ext::VerifyDex (see native/core_ext/dex_verifier.h — the
// single malformed-dex safety gate). So secondary dex-table indices (a verified
// field_id's class_idx/name_idx/type_idx, method_id's class_idx, etc.) are
// in-range by construction; we index the string / type-name tables directly. The
// old SafeAt() bounds-checked accessor was removed as redundant with the verifier.
// Indices from EXTERNAL callers (the `*idx` parameters below) are NOT covered by
// the verifier and keep their own `if (idx >= table.size())` guards.

// ─── Encoded value / array byte-stream parsers ────────────────────────────
// dex spec: https://source.android.com/docs/core/runtime/dex-format#encoded-value
// We mirror androguard `EncodedValue` (core/dex/__init__.py:1781) and
// `DvClass.get_source` (decompile.py:354) to produce byte-identical text.

using U1 = dex::u1;

uint32_t ReadULEB128(const U1*& p, const U1* end) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (p < end) {
        uint8_t b = *p++;
        result |= static_cast<uint32_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return result;
        shift += 7;
        if (shift >= 32) break;
    }
    return result;
}

// Read N bytes (little-endian) as a plain unsigned 64-bit integer. Signedness
// is the CALLER's: a SHORT / INT / LONG caller passes the result through
// `SignExtend` (dexllm#91 — androguard `_getintvalue` stops here, which is why
// it prints `-1` as `255`); CHAR and every index arm use it as-is.
uint64_t ReadIntLE(const U1*& p, const U1* end, size_t nbytes) {
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes && p < end; ++i) {
        v |= static_cast<uint64_t>(*p++) << (8 * i);
    }
    return v;
}

// A float/double payload is "zero-extended to the RIGHT" (dex spec): the stored
// bytes are the MOST significant ones and the omitted low-order bytes are the
// zeros. ART reads them the same way (`EncodedArrayValueIterator` ->
// `ReadUnsignedInt(..., fill_on_right = true)`), so a 2-byte `80 3F` is
// 0x3F800000 = 1.0f and NOT the 0x00003F80 denormal a left-justified read gives.
//
// dexllm#70 — `DecodeEncodedValueText` (the static-field initializer renderer,
// below) used to left-justify, so a SHORT-encoded initializer rendered as a
// denormal on 332 corpus lines. It shares these now, so the rule is stated in
// exactly one place for both readers. A FULL-WIDTH encoding is where the two
// readings agree, which is why every pre-existing float assertion in the suite
// was blind to it.
double DecodeEncodedFloat(uint64_t raw, size_t nbytes) {
    uint32_t bits = nbytes >= 4
                        ? static_cast<uint32_t>(raw)
                        : static_cast<uint32_t>(raw << (8 * (4 - nbytes)));
    float f;
    std::memcpy(&f, &bits, sizeof(f));
    return static_cast<double>(f);
}

double DecodeEncodedDouble(uint64_t raw, size_t nbytes) {
    uint64_t bits = nbytes >= 8 ? raw : (raw << (8 * (8 - nbytes)));
    double d;
    std::memcpy(&d, &bits, sizeof(d));
    return d;
}

// The gate's own nesting cap (`VerifyEncodedValue` kMaxDepth). dexllm#71 - the
// arms below used to lean on it directly, with a comment saying it "bounds this
// walk too". It does, in lockstep. On a desync the nesting is bounded only by
// `end - p`, i.e. one frame per 0x1c byte, which is a stack overflow no
// try/catch can contain - the emit-walk / ShortCircuitStruct family. Same cap,
// enforced here, at the same cutoff (a top-level value is depth 0, so a 17th
// nested level is refused by both).
constexpr int kEncodedValueMaxDepth = 16;

// dexllm#67's bounded method_handle resolver, defined below and forward-declared
// because the 0x16 arm needs it. REUSED rather than re-derived: it is the one
// place that bounds both the handle index and the handle's own member index,
// and this repo's standing lesson is that a rule read a second time drifts
// (dexllm#70). Moving it up would make the diff a move rather than a change.
bool ResolveMethodHandle(DexItemCodeSource& src, const dexkit::DexItem& item,
                         uint16_t dex_id, uint32_t mh_idx,
                         dad::IDexCodeSource::CallSiteArg& out);

// Defined below beside ParseCallSiteArg, its first caller; declared here so
// the static-initializer decoder shares it rather than re-deriving it (dexllm#91).
int64_t SignExtend(uint64_t v, size_t nbytes);

// Decode a single EncodedValue and produce Java-equivalent text.
//
// `expression` says which of two things the text is. TRUE (the common case) is
// a Java expression, emitted as `= text`. FALSE is a value with no expression
// form at all — a METHOD_HANDLE, a METHOD, an ANNOTATION, or an array holding
// one — which the caller carries as a trailing comment (dexllm#64). Before
// that issue those five returned EMPTY, so a field with an unrenderable value
// and a field with no value produced byte-identical output, and the constant
// was recoverable from nowhere else: `decompile_class` is the only surface
// that reads static_values at all.
//
// Both reference decompilers do worse here, which is why this diverges from
// both rather than following either. androguard renders the wrapper object,
// so 0x1c/0x1d emit a MEMORY ADDRESS — non-deterministic across runs, which
// this project gates against. jadx 1.5.0 THROWS on 0x15/0x16 (`Can't decode
// value`) and loses the whole CLASS, and emits a bare `= ;` for 0x1a. Its
// 0x1c `{…}` is the one rendering worth matching, and this matches it.
//
// p advances past the consumed bytes regardless — the dexllm#63 property.
struct EncodedValueText {
    std::string text;
    bool expression = true;
};

EncodedValueText DecodeEncodedValueText(const U1*& p,
                                        const U1* end,
                                        const dexkit::DexItem& item,
                                        DexItemCodeSource& src,
                                        uint16_t dex_id,
                                        int depth = 0) {
    if (p >= end) return {};
    if (depth > kEncodedValueMaxDepth) return {};
    U1 header = *p++;
    uint8_t value_arg = (header >> 5) & 0x07;
    uint8_t value_type = header & 0x1F;
    size_t nbytes = static_cast<size_t>(value_arg) + 1;
    switch (value_type) {
        case 0x00: {  // BYTE — 1 byte, treated as signed for `hex()` output
            uint64_t raw = ReadIntLE(p, end, 1);
            int8_t v = static_cast<int8_t>(raw & 0xFF);
            char buf[16];
            if (v < 0) std::snprintf(buf, sizeof(buf), "-0x%x", -static_cast<int>(v));
            else       std::snprintf(buf, sizeof(buf), "0x%x", static_cast<int>(v));
            return {std::string(buf)};
        }
        // dexllm#91 — SHORT / INT / LONG are SIGN-extended from their
        // `value_arg + 1` bytes (dex spec; ART `ReadSignedInt`/`ReadSignedLong`).
        // This arm used to read all four unsigned, ported bug-compatibly from
        // androguard's `_getintvalue`, so `-1` stored in one byte rendered
        // `255` and `0xff000000` rendered `4278190080` — a wrong VALUE, and
        // past the type's range an uncompilable one. Beyond-DAD, the same
        // posture as the IEEE754 / null / true / false corrections on this path.
        // `SignExtend` is the one ParseCallSiteArg already uses, so the rule is
        // read once in this file (dexllm#70's lesson).
        case 0x02:   // SHORT
        case 0x04: { // INT
            return {std::to_string(SignExtend(ReadIntLE(p, end, nbytes), nbytes))};
        }
        case 0x06: { // LONG — dexllm#92: the method body's spelling, `L` suffix
            return {dexkit::dad::FormatLongLiteral(
                SignExtend(ReadIntLE(p, end, nbytes), nbytes))};
        }
        case 0x03: { // CHAR — the ONE unsigned member: zero-extended.
            return {std::to_string(ReadIntLE(p, end, nbytes))};
        }
        case 0x10: {  // FLOAT — 32-bit IEEE754, "zero-extended to the right"
            // dexllm#70 — the payload's stored bytes are the MOST significant
            // ones (see `DecodeEncodedFloat` above); this used to fill from the
            // LSB end, which turned every SHORT encoding into a denormal.
            //
            // We diverge from DAD here (DAD reads it as LE unsigned and emits
            // the resulting huge integer, which isn't valid Java). DAD's
            // `_getintvalue` has `# TODO: parse floats/doubles correctly`.
            //
            // `nbytes` is 1..4 here — the gate (`VerifyEncodedValue`, 0x10 arm)
            // rejects `value_arg > 3` — so `ReadIntLE` consumes exactly the
            // declared payload and no excess-byte clamp is needed.
            float f = static_cast<float>(
                DecodeEncodedFloat(ReadIntLE(p, end, nbytes), nbytes));
            if (std::isnan(f)) return {std::string("Float.NaN")};
            if (std::isinf(f)) return {f > 0 ? std::string("Float.POSITIVE_INFINITY")
                                             : std::string("Float.NEGATIVE_INFINITY")};
            char buffer[40];
            // %.9g is the round-trip precision for IEEE754 binary32.
            std::snprintf(buffer, sizeof(buffer), "%.9gf", static_cast<double>(f));
            return {std::string(buffer)};
        }
        case 0x11: {  // DOUBLE — 64-bit IEEE754, "zero-extended to the right"
            // `nbytes` is 1..8 (the gate's 0x11 arm allows every value_arg).
            double d = DecodeEncodedDouble(ReadIntLE(p, end, nbytes), nbytes);
            if (std::isnan(d)) return {std::string("Double.NaN")};
            if (std::isinf(d)) return {d > 0 ? std::string("Double.POSITIVE_INFINITY")
                                             : std::string("Double.NEGATIVE_INFINITY")};
            char buffer[48];
            // %.17g is the round-trip precision for IEEE754 binary64.
            std::snprintf(buffer, sizeof(buffer), "%.17g", d);
            return {std::string(buffer)};
        }
        // dexllm#71 — the four arms below index a table with the value they
        // just read, and used to do it WITHOUT a bound, on the grounds that
        // `VerifyEncodedValue` had already checked it. That promise is real,
        // and it is about the value at a given OFFSET: it holds only while this
        // decoder walks the `encoded_array` in LOCKSTEP with the gate — same
        // element boundaries, same consumed widths. A decoder that consumes the
        // wrong number of bytes for any one element reads DIFFERENT bytes for
        // every element after it, and the index it then extracts was validated
        // by nothing. dexllm#70's over-consume mutants proved that is a CRASH
        // rather than a wrong answer: SIGSEGV in `decompile_class` on ordinary,
        // well-formed corpus APKs, judged by subprocess exit status, and gone
        // when exactly these four bounds are added.
        //
        // Lockstep holds today (`nbytes` is derived from the header here
        // exactly as the gate derives it, which
        // `tests/test_encoded_value_lockstep.py` pins per type code and per
        // accepted `arg`, and whose `nbytes` DEFINITION it pins as a literal -
        // a correctness reviewer showed an arm-text-only audit is blind to the
        // one line the argument rests on), so no loadable dex can reach these
        // bails and the a/b is a 0-diff. They
        // are defence in depth for a property that was maintained by two
        // `switch` statements agreeing BY HAND, in two files. Bounding at the
        // READER is the tier the safety contract permits, and it is the tier
        // the 0x15 / 0x16 / 0x1a / 0x1d arms of this same function already use
        // — 0x15 and 0x1a in this exact form, 0x16 through
        // `ResolveMethodHandle`'s `false`, 0x1d as an inline `?`.
        //
        // `{}` is "could not render". At TOP level that is indistinguishable
        // from "this field has no initializer" - `DecodeStaticInitMap` drops an
        // empty text, which is the very shape dexllm#64 removed for the values
        // it could not SPELL. Acceptable only because this path is unreachable
        // on a loadable dex: refusing beats inventing, and there is nothing to
        // report about a value that is only reachable through a decoder bug.
        // Nested in a 0x1c/0x1d it does render, as `?`.
        case 0x17: {  // STRING
            uint64_t idx = ReadIntLE(p, end, nbytes);
            const auto& strings = item.GetStrings();
            if (idx >= strings.size()) return {};
            // dexllm#83 — the SAME escaper the method-body path uses, so one
            // pool string renders one way in a declaration and in a body. (NOT
            // in the `// = ...` comment path: a string nested in a value with no
            // Java expression form is additionally `CommentSafe`d, which folds
            // every backslash and separator so a comment cannot be terminated —
            // dexllm#64. Deliberate, and 0-incidence on the corpus.) It takes raw
            // MUTF-8 and emits its own surrounding quotes, so the wrapping
            // quotes and the empty-value special case both go away (it renders
            // an empty string as `""` already).
            //
            // What it replaced, `PythonUnicodeEscape`, mimicked Python's
            // `unicode-escape` because DAD renders an EncodedValue through
            // `repr`, and that heritage cost two things: `\xNN`, which is NOT a
            // Java escape at all (18 declaration lines that do not compile - of
            // the 2,051 distinct String initializers the corpus renders, javac
            // rejects 17 under the old spelling and 0 under this one), and a
            // `\uXXXX` for every non-ASCII BMP char where the method body two
            // lines down shows the character. 156 lines move, all of them
            // declarations. It was also a SECOND hand-rolled MUTF-8 decoder that
            // worked only because MUTF-8's 1/2/3-byte forms coincide with
            // UTF-8's shape — the consolidation onto `dad::mutf8` never reached
            // it, which is the drift dexllm#63 and dexllm#70 each paid for.
            //
            // dexllm#22's `"` escaping is PRESERVED: EscapeJavaString escapes
            // `"`, `\` and `'`, so a crafted initializer still cannot end the
            // literal early and append a fabricated field declaration.
            // tests/test_string_literal_escaping.py holds all of this, including
            // a SOURCE pin that this arm must CALL the shared escaper rather
            // than grow a correct copy of it.
            return {dexkit::dad::EscapeJavaString(strings[idx])};
        }
        case 0x18: {  // TYPE — class literal "pkg.Cls.class" or "int[].class"
            uint64_t idx = ReadIntLE(p, end, nbytes);
            const auto& type_names = item.GetTypeNames();
            if (idx >= type_names.size()) return {};  // dexllm#71 — see 0x17
            // dad::GetType handles primitives (V/Z/B/.../J → void/boolean/...),
            // reference types ("Lpkg/Cls;" → "pkg.Cls"), and arrays.
            return {dexkit::dad::GetType(type_names[idx]) + ".class"};
        }
        case 0x19:   // FIELD — constant field reference: "Cls.NAME"
        case 0x1b: { // ENUM  — same shape; semantically an enum constant.
            uint64_t idx = ReadIntLE(p, end, nbytes);
            const auto& reader = item.GetReader();
            const auto& strings = item.GetStrings();
            const auto& type_names = item.GetTypeNames();
            const auto field_ids = reader.FieldIds();
            if (idx >= field_ids.size()) return {};  // dexllm#71 — see 0x17
            // Bounding the OUTER index is what covers the inner two: `f` is now
            // a real field_id, whose class_idx/name_idx the verifier's intra
            // pass bounded against type_ids/string_ids — a per-structure check
            // that does not depend on this walk being in lockstep with anything.
            const auto& f = field_ids[idx];
            std::string out;
            out += dexkit::dad::GetType(type_names[f.class_idx]);
            out += '.';
            out.append(strings[f.name_idx]);
            return {out};
        }
        case 0x15: {  // METHOD_TYPE — an index into proto_ids
            // The one member of this family that IS a valid Java expression:
            // `MethodType.methodType(Ret.class, …)` is exactly how a MethodType
            // constant is written, and it is what the IR path already emits for
            // an invoke-custom bootstrap (dexllm#67) — through the SAME helper,
            // so the two layers cannot spell it differently.
            //
            // The index is verifier-bounded (`VerifyEncodedValue`, 0x15 arm,
            // against `proto_ids_size`), so `ProtoIds()[idx]` is in range; the
            // bail below is for a dex the gate never saw.
            uint64_t idx = ReadIntLE(p, end, nbytes);
            const auto proto_ids = item.GetReader().ProtoIds();
            if (idx >= proto_ids.size()) return {};
            return {dexkit::dad::MethodTypeText(BuildProto(item, proto_ids[idx]))};
        }
        case 0x16: {  // METHOD_HANDLE — an index into the method_handle section
            // A method handle has NO Java expression form, so it renders as the
            // reference it names and rides as a comment.
            //
            // THE INDEX IS VERIFIER-BOUNDED as of dexllm#72 (ART :1212 against
            // the map's method_handle count, :1204 capping its width). This
            // paragraph said the OPPOSITE in the present tense until an
            // adversarial review read it — it was written when the arm was the
            // consumer that had to bound the value itself, which is why the
            // bound is ALSO here: the tier the safety contract permits for an
            // out-of-scope section, and the same place dexllm#67's `GetCallSite`
            // bounds it. `ResolveMethodHandle` bounds BOTH levels — the handle
            // index against the section, and the handle's own field_or_method_id
            // through `Get*RefTriple` (dexllm#59 closed the latter at the gate
            // too). Neither is redundant: `ParseCallSiteArg` calls the same
            // resolver for a call_site array the gate does NOT walk.
            //
            // The width used to be the odd one out: 0x15/0x1a go through the
            // gate's `idx` lambda, which rejects arg > 3, while 0x16 used
            // `skip(arg + 1)` with no cap, so an EIGHT-byte index was gate-legal
            // and truncating it to uint32_t would FABRICATE handle 0 for a value
            // naming none. dexllm#72 ported ART :1204/:1212, so both halves are
            // refused at load and the clause below is now DEAD on this route:
            // `arg <= 3` caps `idx` at 0xFFFFFFFF, so the comparison cannot fire.
            // It stays as defence in depth and is pinned at source, because
            // nothing behavioural can reach it any more. What is NOT dead is the
            // bound one level down — `ResolveMethodHandle`'s own
            // `mh_idx >= handles.size()`, which `ParseCallSiteArg` shares and a
            // crafted call_site still reaches, since a call_site's CONTENTS are
            // deliberately not gate-read. That arm carried no width clause of
            // its own until dexllm#74, which mirrored this one across all four
            // of its index arms; there the clause is LIVE, because nothing caps
            // a call_site element's value_arg. `ReadIntLE` reads (arg+1) bytes
            // into a uint64 regardless, so consumption still matches the gate
            // and the comparison cannot wrap.
            uint64_t idx = ReadIntLE(p, end, nbytes);
            dad::IDexCodeSource::CallSiteArg h;
            if (idx > UINT32_MAX ||
                !ResolveMethodHandle(src, item, dex_id,
                                     static_cast<uint32_t>(idx), h)) {
                return {};
            }
            return {dexkit::dad::MethodHandleText(h.text, h.member,
                                                  static_cast<uint32_t>(h.ival)),
                    false};
        }
        case 0x1a: {  // METHOD — an index into method_ids
            // `Cls::name` — a method reference, which Java can only assign to a
            // functional interface, so this is a comment too. jadx renders the
            // same value as a bare `= ;`, i.e. a syntax error; androguard
            // renders the Python list `['Lcom/Foo;', 'bar', '()V']`.
            //
            // Index verifier-bounded against `method_ids_size`; a verified
            // method_id's class_idx/name_idx are in-range by CheckIntra.
            uint64_t idx = ReadIntLE(p, end, nbytes);
            const auto method_ids = item.GetReader().MethodIds();
            if (idx >= method_ids.size()) return {};
            const auto& m = method_ids[idx];
            return {dexkit::dad::MethodRefText(item.GetTypeNames()[m.class_idx],
                                               item.GetStrings()[m.name_idx]),
                    false};
        }
        case 0x1c: {  // ARRAY — `{a, b, c}`, a real Java array initializer
            // Recursion depth is capped at 16 by the gate (`VerifyEncodedValue`
            // kMaxDepth) AND, since dexllm#71, by `depth` here - the gate's cap
            // bounds this walk only while the two are in lockstep.
            //
            // The array is an EXPRESSION only if every element is one: an array
            // holding a method handle has no expression form either, and the
            // whole `{…}` moves to the comment. That composition is why the flag
            // is carried per value rather than decided per type.
            uint32_t sz = ReadULEB128(p, end);
            EncodedValueText out;
            out.text = "{";
            for (uint32_t i = 0; i < sz && p < end; ++i) {
                if (i) out.text += ", ";
                EncodedValueText el = DecodeEncodedValueText(p, end, item, src, dex_id, depth + 1);
                // An element CAN render to nothing, and the arm that makes it
                // so is thirty lines up: a 0x16 whose index the gate does not
                // bound and `ResolveMethodHandle` cannot resolve. Both reviewers
                // reached `{?}` with a one-byte craft. A hole would silently
                // shift the list, so it is spelled — and it demotes the array to
                // a comment, because `= {?}` is not compilable Java.
                out.text += el.text.empty() ? "?" : el.text;
                if (!el.expression || el.text.empty()) out.expression = false;
            }
            out.text += "}";
            return out;
        }
        case 0x1d: {  // ANNOTATION — `@Type(name = value, …)`
            // Never an expression: Java has no way to initialize a field with an
            // annotation. Rendered anyway, because the alternative is the shape
            // dexllm#64 exists to remove.
            //
            // type_idx and every name_idx are verifier-bounded
            // (`VerifyEncodedAnnotation`). The name is bounded as a STRING
            // index only — never validated as a member name — so it can be ANY
            // pool string: a raw newline is the smallest part of it, and a
            // control character, a C1, a Unicode line separator or a literal
            // `\uXXXX` (which javac translates BEFORE it recognises comments,
            // JLS 3.3) all forge a line just as well. `CommentSafe` at the emit
            // site neutralises the lot by leaving no backslash in the text.
            uint32_t type_idx = ReadULEB128(p, end);
            uint32_t sz = ReadULEB128(p, end);
            const auto& type_names = item.GetTypeNames();
            const auto& strings = item.GetStrings();
            EncodedValueText out;
            out.expression = false;
            out.text = "@";
            out.text += type_idx < type_names.size()
                            ? dexkit::dad::GetType(type_names[type_idx]) : "?";
            if (sz) out.text += "(";
            for (uint32_t i = 0; i < sz && p < end; ++i) {
                if (i) out.text += ", ";
                uint32_t name_idx = ReadULEB128(p, end);
                out.text += name_idx < strings.size()
                                ? std::string(strings[name_idx]) : "?";
                out.text += " = ";
                EncodedValueText el = DecodeEncodedValueText(p, end, item, src, dex_id, depth + 1);
                out.text += el.text.empty() ? "?" : el.text;
            }
            if (sz) out.text += ")";
            return out;
        }
        case 0x1e:   // NULL — DAD emits the Python literal "None" (value=None,
                     // but the EncodedValue wrapper is truthy so the
                     // initializer is still written). "None" is not valid Java.
                     // Production fix (same precedent as the float/double
                     // IEEE754 decode — this decoder lives in core_ext, not the
                     // parity-tested dad_cpp surface, so no *DADFaithful sibling):
                     // emit spec-correct "null".
            return {std::string("null")};
        case 0x1f:   // BOOLEAN — DAD emits the Python literals "True"/"False",
                     // which are not valid Java. Production fix: emit the Java
                     // literals "true"/"false".
            return {value_arg ? std::string("true") : std::string("false")};
        default:
            // An unknown type code costs a missing RENDER; it must not cost a
            // DESYNC. `nbytes` is the (arg+1) width of every fixed-payload
            // encoded_value, so advancing by it keeps the cursor on a value
            // boundary for anything the gate might accept in future — the same
            // structural defence `ScanEncodedValueStrings` (dexkit_ext.cpp), the
            // THIRD encoded_value decoder in this repo, already has, and the
            // reason that one never carried this bug while this one did.
            // Unreachable today: `VerifyEncodedValue` rejects every code outside
            // the 18 the switch now covers, and `static_values_off` is verified.
            // Defence in depth for the NEXT code, not a fix for a live path.
            (void)ReadIntLE(p, end, nbytes);
            return {};
    }
}

// Walk ClassData to recover the declaration-order field_idx lists for the
// class. DAD emits static fields first, then instance fields (mirroring the
// ClassData layout). `class_field_ids` from DexItem isn't guaranteed to be
// in this order, so we re-derive it here.
struct OrderedFields {
    std::vector<uint32_t> static_ids;
    std::vector<uint32_t> instance_ids;
};
OrderedFields ParseClassFieldOrder(const dexkit::DexItem& item,
                                   const dex::ClassDef& cdef) {
    OrderedFields out;
    if (cdef.class_data_off == 0) return out;
    const auto& reader = item.GetReader();
    const U1* data = reader.dataPtr<U1>(cdef.class_data_off);
    if (!data) return out;
    const U1* data_end = data + (1u << 20);  // generous cap per class
    if (auto* img = item.GetImage()) {       // clamp to the real mmap end
        const U1* mmap_end =
            reinterpret_cast<const U1*>(img->data()) + img->len();
        if (mmap_end < data_end) data_end = mmap_end;
    }

    uint32_t static_n   = ReadULEB128(data, data_end);
    uint32_t instance_n = ReadULEB128(data, data_end);
    (void)ReadULEB128(data, data_end);   // direct_methods_size
    (void)ReadULEB128(data, data_end);   // virtual_methods_size

    auto read_field_list = [&](uint32_t n, std::vector<uint32_t>& dst) {
        dst.reserve(n);
        uint32_t cur = 0;
        for (uint32_t i = 0; i < n; ++i) {
            uint32_t diff = ReadULEB128(data, data_end);
            (void)ReadULEB128(data, data_end);   // access_flags
            cur = (i == 0) ? diff : (cur + diff);
            dst.push_back(cur);
        }
    };
    read_field_list(static_n,   out.static_ids);
    read_field_list(instance_n, out.instance_ids);
    return out;
}

// Decode the EncodedArray @ static_values_off and pair each value with the
// matching static field_idx (positional). Returns field_idx → the rendered
// value and whether it is a Java EXPRESSION; a field with no EncodedValue
// entry is simply absent from the map. Since dexllm#64 the only values that
// render to nothing are ones this decoder could not RESOLVE (a crafted index),
// not ones it declines to spell.
std::unordered_map<uint32_t, EncodedValueText>
DecodeStaticInitMap(const dexkit::DexItem& item,
                    const dex::ClassDef& cdef,
                    const std::vector<uint32_t>& static_field_idxs,
                    DexItemCodeSource& src,
                    uint16_t dex_id) {
    std::unordered_map<uint32_t, EncodedValueText> init_map;
    if (cdef.static_values_off == 0 || static_field_idxs.empty()) {
        return init_map;
    }
    const auto& reader = item.GetReader();
    const U1* sv = reader.dataPtr<U1>(cdef.static_values_off);
    if (!sv) return init_map;
    const U1* sv_end = sv + (1u << 20);
    if (auto* img = item.GetImage()) {       // clamp to the real mmap end
        const U1* mmap_end =
            reinterpret_cast<const U1*>(img->data()) + img->len();
        if (mmap_end < sv_end) sv_end = mmap_end;
    }
    uint32_t value_count = ReadULEB128(sv, sv_end);
    if (value_count > static_field_idxs.size()) {
        value_count = static_field_idxs.size();
    }
    init_map.reserve(value_count);
    for (uint32_t i = 0; i < value_count; ++i) {
        EncodedValueText value = DecodeEncodedValueText(sv, sv_end, item, src, dex_id);
        if (!value.text.empty()) {
            init_map.emplace(static_field_idxs[i], std::move(value));
        }
    }
    return init_map;
}


// ─── dexllm#67 — call-site reading (invoke-custom's operand) ─────────────
//
// Read WITHOUT touching the vendored slicer. `Reader` exposes no call-site
// accessor, and the issue assumed one had to be added; it does not, because
// the section is a `u4` array found through the map and this file already
// reads raw sections that way (`BuildProto`'s type_list, the static_values
// walk). One fewer entry for the pile dexllm#65 records as uncataloguable.
//
// EVERYTHING READ HERE IS UNVERIFIED. `VerifyDex` bounds the call_site_id
// section's EXTENT (dexllm#57's `CheckMap`) and nothing else — ART's
// `CheckInterCallSiteIdItem` is not ported — so `data_off`, the element type
// codes and every index inside are attacker-controlled. Each is bounded here,
// which is the reader tier the safety contract permits (dexllm#66's
// precedent); a failure reports `ok == false` rather than guessing.
constexpr uint16_t kMapCallSiteIdItem = 0x0007;

// method_handle_type codes (dex spec §method_handle_item). 0x00-0x03 name a
// FIELD, 0x04 and up name a METHOD.
constexpr uint16_t kMhFirstMethodKind = 0x04;
constexpr uint16_t kMhInvokeConstructor = 0x06;

// The mapping's bounds for one logical dex, as a SIZE so an offset is bounded
// before a pointer is formed from it. Upper end is the real mmap end, which is
// the same clamp `BuildProto` and the static_values walk already use.
struct ImageSpan {
    const U1* base = nullptr;
    size_t avail = 0;
    explicit operator bool() const { return base != nullptr; }
};

ImageSpan SpanOf(const dexkit::DexItem& item) {
    dexkit::MemMap* img = item.GetImage();
    if (img == nullptr || !img->ok()) return {};
    // The base every offset in this dex resolves against — the slicer's own
    // `image_`. NOT `dataPtr<U1>(0)`: its guard is
    // `SLICER_CHECK_GE(offset, header_->data_off && …)`, which rejects offset 0
    // outright.
    //
    // `Header()` alone is WRONG for a v41 CONTAINER slice, and the slicer proves
    // it: `Reader`'s ctor sets `header_ = ptr<Header>(0)` (the SLICE) and only
    // then `ValidateHeader` does `image_ -= header_->ContainerOff()` — so the
    // header address is slice-relative while every offset is container-relative.
    // On AOSP's own `multidex-container.dex` the second slice sits at +564 with
    // `map_off` 1332 in a 1468-byte container, so a slice-based span rejects its
    // own map; a container geometry where the sum lands back in range would read
    // ANOTHER slice's bytes and could fabricate a bootstrap chain from them.
    // (Found by a correctness reviewer, with that measurement.)
    const dex::Header* hdr = item.GetReader().Header();
    if (hdr == nullptr) return {};
    const U1* base = reinterpret_cast<const U1*>(hdr) - hdr->ContainerOff();
    const U1* img_end = reinterpret_cast<const U1*>(img->data()) + img->len();
    if (base == nullptr || base >= img_end) return {};
    return {base, static_cast<size_t>(img_end - base)};
}

// (offset, count) of one map section, or nullopt when the map does not carry
// it — which is the ordinary case: a dex with no invoke-custom has no
// call_site_id section at all.
std::optional<std::pair<uint32_t, uint32_t>>
FindMapSection(const dexkit::DexItem& item, uint16_t want_type) {
    const dex::Header* hdr = item.GetReader().Header();
    ImageSpan span = SpanOf(item);
    if (hdr == nullptr || !span) return std::nullopt;
    if (hdr->map_off >= span.avail ||
        span.avail - hdr->map_off < sizeof(uint32_t)) {
        return std::nullopt;
    }
    const U1* mp = span.base + hdr->map_off;
    uint32_t nitems;
    std::memcpy(&nitems, mp, sizeof(nitems));
    const size_t room = span.avail - hdr->map_off - sizeof(uint32_t);
    if (nitems > room / sizeof(dex::MapItem)) return std::nullopt;
    for (uint32_t i = 0; i < nitems; ++i) {
        dex::MapItem mi;
        std::memcpy(&mi, mp + sizeof(uint32_t) + i * sizeof(dex::MapItem),
                    sizeof(mi));
        if (mi.type == want_type) return std::make_pair(mi.offset, mi.size);
    }
    return std::nullopt;
}

// uleb128, bounded. A truncated stream stops at `end` and yields what it read,
// which the caller then fails on (the element count will not be satisfiable).
uint32_t ReadULeb128(const U1*& p, const U1* end) {
    uint32_t result = 0;
    for (unsigned shift = 0; shift < 32 && p < end; shift += 7) {
        U1 b = *p++;
        result |= static_cast<uint32_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) break;
    }
    return result;
}

// Sign-extend the low `nbytes` of a little-endian payload, which is what an
// encoded BYTE/SHORT/INT/LONG is (CHAR is the one unsigned member and its
// caller masks instead). Two callers: `ParseCallSiteArg` and, since dexllm#91,
// `DecodeEncodedValueText`.
int64_t SignExtend(uint64_t v, size_t nbytes) {
    if (nbytes == 0 || nbytes >= 8) return static_cast<int64_t>(v);
    const unsigned shift = static_cast<unsigned>(64 - 8 * nbytes);
    return static_cast<int64_t>(v << shift) >> shift;  // arithmetic, C++20
}

// One `method_handle_item`, resolved to (owner, member, signature) + its kind.
// The section's EXTENT is verifier-bounded (dexllm#57's `CheckMap`); the INDEX
// inside it is not, so it is bounded here, and the member index is bounded by
// `Get*RefTriple` itself.
bool ResolveMethodHandle(DexItemCodeSource& src, const dexkit::DexItem& item,
                         uint16_t dex_id, uint32_t mh_idx,
                         dad::IDexCodeSource::CallSiteArg& out) {
    const auto handles = item.GetReader().MethodHandles();
    if (mh_idx >= handles.size()) return false;
    const dex::MethodHandle& mh = handles[mh_idx];
    const auto triple =
        mh.method_handle_type >= kMhFirstMethodKind
            ? src.GetMethodRefTriple(dex_id, mh.field_or_method_id)
            : src.GetFieldRefTriple(dex_id, mh.field_or_method_id);
    if (triple[0].empty() || triple[1].empty()) return false;
    out.kind = dad::IDexCodeSource::CallSiteArg::Kind::Handle;
    out.ival = mh.method_handle_type;
    out.text = std::string(triple[0]);
    out.member = std::string(triple[1]);
    out.sig = std::string(triple[2]);
    return true;
}

// One encoded_value of a call_site's array, as a TYPED value.
//
// Returns false for a type code that has no faithful Java literal, which makes
// the whole call site unresolved. `p` is advanced past the payload EITHER WAY,
// so the parse cannot desync — the dexllm#63 property, and the reason this
// decoder belongs to the `ScanEncodedValueStrings` family rather than the
// case-per-type one (it implements the codes a call site may legally carry,
// not all 18).
bool ParseCallSiteArg(const U1*& p, const U1* end,
                      DexItemCodeSource& src, const dexkit::DexItem& item,
                      uint16_t dex_id,
                      dad::IDexCodeSource::CallSiteArg& out) {
    using Kind = dad::IDexCodeSource::CallSiteArg::Kind;
    if (p >= end) return false;
    const U1 header = *p++;
    const size_t nbytes = static_cast<size_t>((header >> 5) & 0x07) + 1;
    switch (header & 0x1F) {
        case 0x03: {  // CHAR — the ONE unsigned member: zero-extended, never
                      // sign-extended (ART reads it with `ReadUnsignedInt`).
                      // Masking a sign-extended value cannot undo the damage —
                      // a 1-byte 0x80 becomes 0xFF80 = 65408 instead of 128,
                      // which d8 emits for any char in 128..255.
            out.kind = Kind::Int;
            out.ival = static_cast<int64_t>(ReadIntLE(p, end, nbytes) & 0xFFFF);
            return true;
        }
        case 0x00:   // BYTE
        case 0x02:   // SHORT
        case 0x04: { // INT — signed
            out.kind = Kind::Int;
            out.ival = SignExtend(ReadIntLE(p, end, nbytes), nbytes);
            return true;
        }
        case 0x06: {  // LONG
            out.kind = Kind::Long;
            out.ival = SignExtend(ReadIntLE(p, end, nbytes), nbytes);
            return true;
        }
        case 0x10: {  // FLOAT — zero-extended to the RIGHT, like every other
            out.kind = Kind::Float;  // encoded float in this file.
            out.dval = DecodeEncodedFloat(ReadIntLE(p, end, nbytes), nbytes);
            return true;
        }
        case 0x11: {  // DOUBLE
            out.kind = Kind::Double;
            out.dval = DecodeEncodedDouble(ReadIntLE(p, end, nbytes), nbytes);
            return true;
        }
        // ---- the four INDEX arms (dexllm#74) --------------------------------
        // Each reads `nbytes` = value_arg + 1, i.e. up to EIGHT bytes, into a
        // uint64 and then indexes a table with a uint32. `VerifyEncodedValue`
        // caps value_arg at 3 for every index type it walks — but it does NOT
        // walk a call_site's `encoded_array`: a call_site's CONTENTS are a
        // documented out-of-scope item (dex_verifier.h), bounded at the reader
        // instead (dexllm#67). So an 8-byte index IS gate-legal here, and
        // narrowing it names a DIFFERENT, real entry: 2**32 becomes 0.
        //
        // Every resolver below bounds the NARROWED index, so nothing reads out
        // of range — what came out was a plausible, fully-formed value built
        // from an operand the dex does not contain, handed to an analyst or an
        // LLM with no marker. Refuse instead, which abandons the whole call site
        // and renders nothing: dexllm#67's rule, and what the sibling arm in
        // `DecodeEncodedValueText` has done since dexllm#64.
        //
        // 0x17 bounds the INDEX directly instead (see there) — strictly stronger,
        // and it subsumes the width clause. 0x18 and 0x15 rely on their resolver
        // returning EMPTY for an out-of-range index, a sound proxy only because
        // no legal type name or proto is empty; that proxy is the ONLY range
        // bound those two arms have, so a guard pins it.
        case 0x17: {  // STRING
            uint64_t idx = ReadIntLE(p, end, nbytes);
            if (idx >= item.GetStrings().size()) return false;
            out.kind = Kind::String;
            // Read through the BOUNDED accessor even though the line above
            // already refused everything out of range: a raw `strings[idx]`
            // makes that check memory-safety-critical, and a later edit to it
            // would be a SEGV instead of a wrong answer. Verified — the mutant
            // that removes the check CRASHES the suite with the raw subscript
            // and merely fails a case with this one. `idx < size()` here, so
            // the narrowing cast cannot lose anything.
            out.text = std::string(
                src.GetString(dex_id, static_cast<uint32_t>(idx)));
            // The RANGE, not emptiness: `""` is a legal String constant, so
            // `return !out.text.empty()` would drop a legitimate empty-named
            // call site — while leaving an out-of-range index rendering `""`,
            // which is the fabricated `bsm(lookup(), "", methodType(Void.TYPE))`
            // GetCallSite's own comment exists to prevent. An adversarial
            // reviewer reached that on a `verify()`-valid dex with a FOUR-byte
            // craft — shorter than the 8-byte one the width clause closes — and
            // showed the same out-of-range index abandoning the site on the
            // three sibling arms and not on this one. This bound SUBSUMES the
            // width clause (a `size()` cannot reach 2**32), so it replaces it
            // rather than joining it. `item.GetStrings()` is the accessor the
            // sibling decoder in this same file already uses.
            return true;
        }
        case 0x18: {  // TYPE — a class literal
            uint64_t idx = ReadIntLE(p, end, nbytes);
            if (idx > UINT32_MAX) return false;
            out.kind = Kind::Class;
            out.text = std::string(src.GetTypeName(dex_id, static_cast<uint32_t>(idx)));
            return !out.text.empty();
        }
        case 0x15: {  // METHOD_TYPE — a proto index (dexllm#57 named the code)
            uint64_t idx = ReadIntLE(p, end, nbytes);
            if (idx > UINT32_MAX) return false;
            out.kind = Kind::Proto;
            out.text = std::string(src.GetProto(dex_id, static_cast<uint32_t>(idx)));
            return !out.text.empty();
        }
        case 0x16: {  // METHOD_HANDLE — an index into the method_handle section
            uint64_t idx = ReadIntLE(p, end, nbytes);
            if (idx > UINT32_MAX) return false;
            return ResolveMethodHandle(src, item, dex_id,
                                       static_cast<uint32_t>(idx), out);
        }
        case 0x1E:   // NULL — not a legal bootstrap argument (the dex spec
                     // lists the primitive, String, Class, MethodType and
                     // MethodHandle forms and nothing else), and it carries no
                     // payload, so there is nothing to skip.
            return false;
        case 0x1F:   // BOOLEAN — the value is the arg nibble, no payload
            out.kind = Kind::Bool;
            out.ival = (header >> 5) & 0x01;
            return true;
        default:
            // ENUM / FIELD / METHOD / ARRAY / ANNOTATION: not a legal call-site
            // argument, and none has a faithful Java literal. Advance anyway so
            // this decoder cannot desync (the ARRAY/ANNOTATION payload is not
            // `arg+1` bytes, but the caller abandons the whole call site here,
            // so nothing reads on).
            (void)ReadIntLE(p, end, nbytes);
            return false;
    }
}

}  // namespace

DexItemCodeSource::DexItemCodeSource(dexkit::DexKit& core) : core_(core) {}

std::optional<dexkit::dad::IDexCodeSource::MethodLocator>
DexItemCodeSource::LocateMethod(std::string_view descriptor) {
    // Parse "Lcls;->name(proto)Ret". Strip whitespace first — androguard's
    // EncodedMethod.get_descriptor() inserts spaces between args ("(LA; LB;)V")
    // while our internal proto is spaceless ("(LA;LB;)V"). Types themselves
    // contain no whitespace, so stripping all whitespace is safe.
    std::string normalized;
    normalized.reserve(descriptor.size());
    for (char c : descriptor) {
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') normalized += c;
    }
    std::string_view ndesc{normalized};
    auto arrow = ndesc.find("->");
    if (arrow == std::string_view::npos) return std::nullopt;
    std::string_view class_desc = ndesc.substr(0, arrow);
    std::string_view rest = ndesc.substr(arrow + 2);
    auto open = rest.find('(');
    if (open == std::string_view::npos) return std::nullopt;
    std::string_view name = rest.substr(0, open);
    std::string_view proto = rest.substr(open);

    auto [dex_item, type_idx] = core_.GetClassDeclaredPair(class_desc);
    if (dex_item == nullptr) return std::nullopt;

    const auto& reader = dex_item->GetReader();
    const auto& strings = dex_item->GetStrings();
    const auto method_ids = reader.MethodIds();
    const auto proto_ids = reader.ProtoIds();
    for (size_t i = 0; i < method_ids.size(); ++i) {
        const auto& m = method_ids[i];
        if (m.class_idx != type_idx) continue;
        if (strings[m.name_idx] != name) continue;
        if (BuildProto(*dex_item, proto_ids[m.proto_idx]) != proto) continue;
        return dexkit::dad::IDexCodeSource::MethodLocator{
            static_cast<uint16_t>(dex_item->GetDexId()), static_cast<uint32_t>(i)};
    }
    return std::nullopt;
}

std::vector<dexkit::dad::IDexCodeSource::MethodLocator>
DexItemCodeSource::LocateClassMethods(std::string_view class_descriptor) {
    std::vector<dexkit::dad::IDexCodeSource::MethodLocator> out;
    auto [dex_item, type_idx] = core_.GetClassDeclaredPair(class_descriptor);
    if (dex_item == nullptr) return out;
    const auto& class_method_ids = dex_item->GetClassMethodIds(type_idx);
    out.reserve(class_method_ids.size());
    for (uint32_t midx : class_method_ids) {
        out.push_back({static_cast<uint16_t>(dex_item->GetDexId()), midx});
    }
    return out;
}

uint32_t DexItemCodeSource::GetMethodAccessFlags(uint16_t dex_id,
                                                 uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return 0;
    // DAD-aligned decompilation needs the dex's own bits (declared_synchronized
    // intact) so the Writer can emit that modifier like androguard does.
    // GetMethodAccessFlags is exactly that — the Java-Modifier-compat rewrite
    // upstream used to apply here was removed (see dex_item.h).
    const auto& flags = item->GetMethodAccessFlags();
    return midx < flags.size() ? flags[midx] : 0;
}

std::string_view DexItemCodeSource::GetMethodClassName(uint16_t dex_id,
                                                       uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto& reader = item->GetReader();
    const auto& type_names = item->GetTypeNames();
    const auto method_ids = reader.MethodIds();
    if (midx >= method_ids.size()) return {};  // external caller index — guarded
    return type_names[method_ids[midx].class_idx];
}

std::string_view DexItemCodeSource::GetMethodName(uint16_t dex_id,
                                                  uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto& reader = item->GetReader();
    const auto& strings = item->GetStrings();
    const auto method_ids = reader.MethodIds();
    if (midx >= method_ids.size()) return {};  // external caller index — guarded
    return strings[method_ids[midx].name_idx];
}

std::string DexItemCodeSource::GetMethodProto(uint16_t dex_id,
                                              uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto& reader = item->GetReader();
    const auto method_ids = reader.MethodIds();
    if (midx >= method_ids.size()) return {};
    const auto proto_ids = reader.ProtoIds();
    uint32_t pidx = method_ids[midx].proto_idx;
    if (pidx >= proto_ids.size()) return {};
    return BuildProto(*item, proto_ids[pidx]);
}

// dexllm#60: one proto by PROTO index. GetMethodProto above takes a METHOD index
// and reaches the proto through it; invoke-polymorphic's second operand names a
// proto directly. Routed through the same pointer-stable cache GetMethodRefTriple
// uses, so the result outlives any snapshot and needs no owned copy — and the
// cache already bounds `proto_idx`, which matters here because VerifyInsns
// deliberately does NOT bound the proto half of a polymorphic operand (dexllm#61).
std::string_view DexItemCodeSource::GetProto(uint16_t dex_id, uint32_t pidx) {
    return GetProtoCached(dex_id, pidx);
}

const dex::Code* DexItemCodeSource::GetMethodCode(uint16_t dex_id,
                                                  uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return nullptr;
    return item->GetMethodCode(midx);
}

std::pair<const uint8_t*, const uint8_t*>
DexItemCodeSource::GetDexImageRange(uint16_t dex_id) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {nullptr, nullptr};
    dexkit::MemMap* img = item->GetImage();
    if (!img || !img->ok()) return {nullptr, nullptr};
    const uint8_t* base = reinterpret_cast<const uint8_t*>(img->data());
    return {base, base + img->len()};
}

std::string_view
DexItemCodeSource::GetProtoCached(uint16_t dex_id, uint32_t proto_idx) {
    uint64_t key = ProtoKey(dex_id, proto_idx);
    {
        std::lock_guard lock(proto_cache_mutex_);
        auto it = proto_cache_.find(key);
        if (it != proto_cache_.end()) return it->second;
    }
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto proto_ids = item->GetReader().ProtoIds();
    if (proto_idx >= proto_ids.size()) return {};
    std::string proto = BuildProto(*item, proto_ids[proto_idx]);
    std::lock_guard lock(proto_cache_mutex_);
    auto [it, _] = proto_cache_.emplace(key, std::move(proto));
    return it->second;
}

// dexllm#67 — resolve `call_site_ids[idx]`. See the helper block above for why
// nothing here trusts the verifier beyond the section's extent.
dad::IDexCodeSource::CallSiteInfo
DexItemCodeSource::GetCallSite(uint16_t dex_id, uint32_t call_site_idx) {
    // Every failure path returns a PRISTINE result, never the half-filled one:
    // the bootstrap is resolved before the name is checked, so returning `out`
    // would hand a consumer a real bootstrap beside an empty name and an empty
    // call type — which renders as a plausible, and entirely fabricated,
    // `bsm(lookup(), "", methodType(Void.TYPE))`. `ok == false` must mean
    // nothing was learned.
    CallSiteInfo out;
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (item == nullptr) return {};
    ImageSpan span = SpanOf(*item);
    if (!span) return {};

    auto section = FindMapSection(*item, kMapCallSiteIdItem);
    if (!section) return {};
    const uint32_t cs_off = section->first;
    const uint32_t cs_size = section->second;
    if (call_site_idx >= cs_size) return {};
    if (cs_off >= span.avail ||
        (span.avail - cs_off) / sizeof(uint32_t) < cs_size) {
        return {};
    }
    uint32_t data_off;
    std::memcpy(&data_off,
                span.base + cs_off + call_site_idx * sizeof(uint32_t),
                sizeof(data_off));
    if (data_off == 0 || data_off >= span.avail) return {};

    // encoded_array_item: uleb128 size, then `size` encoded_values.
    const U1* p = span.base + data_off;
    const U1* end = span.base + span.avail;
    const uint32_t count = ReadULeb128(p, end);
    // ART's CheckInterCallSiteIdItem requires the three fixed elements; fewer
    // is a malformed call site, and there is nothing to model without them.
    if (count < 3) return {};

    CallSiteArg e0;
    if (!ParseCallSiteArg(p, end, *this, *item, dex_id, e0)) return {};
    if (e0.kind != CallSiteArg::Kind::Handle) return {};
    out.bootstrap = {e0.text, e0.member, e0.sig};

    CallSiteArg e1;
    if (!ParseCallSiteArg(p, end, *this, *item, dex_id, e1)) return {};
    if (e1.kind != CallSiteArg::Kind::String) return {};
    out.name = e1.text;

    CallSiteArg e2;
    if (!ParseCallSiteArg(p, end, *this, *item, dex_id, e2)) return {};
    if (e2.kind != CallSiteArg::Kind::Proto) return {};
    out.proto = e2.text;

    // Bound the reserve by what could physically remain: `count` is a uleb128
    // read straight out of the image, so a crafted one can claim 2^32-1
    // elements that the parse below would fail on only after the allocation.
    const size_t remaining = static_cast<size_t>(end - p);
    out.args.reserve(std::min<size_t>(count - 3, remaining));
    for (uint32_t i = 3; i < count; ++i) {
        CallSiteArg a;
        if (!ParseCallSiteArg(p, end, *this, *item, dex_id, a)) return {};
        out.args.push_back(std::move(a));
    }
    out.ok = true;
    return out;
}

std::string_view DexItemCodeSource::GetString(uint16_t dex_id, uint32_t idx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto& strings = item->GetStrings();
    if (idx >= strings.size()) return {};
    return strings[idx];
}

std::string_view DexItemCodeSource::GetTypeName(uint16_t dex_id, uint32_t idx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {};
    const auto& type_names = item->GetTypeNames();
    if (idx >= type_names.size()) return {};
    return type_names[idx];
}

std::array<std::string_view, 3>
DexItemCodeSource::GetMethodRefTriple(uint16_t dex_id, uint32_t midx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {{}};
    const auto& reader = item->GetReader();
    const auto& type_names = item->GetTypeNames();
    const auto& strings = item->GetStrings();
    const auto method_ids = reader.MethodIds();
    if (midx >= method_ids.size()) return {{}};
    const auto& m = method_ids[midx];
    // Build proto on the fly. Proto returned by value (string), stored on
    // DexItem? No — we'd need stable storage. Workaround: stash protos in a
    // per-source cache. For now we return a static-thread-local string.
    // SAFER alternative: return the original Smali "(args)Ret" via DexItem
    // helper. DexItem doesn't expose this. We pre-cache here.
    //
    // Simplest correct path: keep a per-DexItem proto cache in this
    // adapter. Allocate on first call, return string_view into it.
    std::array<std::string_view, 3> out;
    out[0] = type_names[m.class_idx];
    out[1] = strings[m.name_idx];
    out[2] = GetProtoCached(dex_id, m.proto_idx);
    return out;
}

std::array<std::string_view, 3>
DexItemCodeSource::GetFieldRefTriple(uint16_t dex_id, uint32_t fidx) {
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return {{}};
    const auto& reader = item->GetReader();
    const auto& type_names = item->GetTypeNames();
    const auto& strings = item->GetStrings();
    const auto field_ids = reader.FieldIds();
    if (fidx >= field_ids.size()) return {{}};  // external caller index — guarded
    const auto& f = field_ids[fidx];
    return {type_names[f.class_idx], strings[f.name_idx],
            type_names[f.type_idx]};
}

// The superclass (empty for java.lang.Object) and direct interfaces a class_def
// names, in class_def order.
static void ReadSupertypes(DexItem& item, const dex::ClassDef& cdef,
                           std::string_view& superclass,
                           std::vector<std::string_view>& interfaces) {
    const auto& type_names = item.GetTypeNames();
    if (cdef.superclass_idx != dex::kNoIndex) {
        superclass = type_names[cdef.superclass_idx];
    }
    if (cdef.interfaces_off != 0) {
        const auto* type_list =
            item.GetReader().dataPtr<dex::TypeList>(cdef.interfaces_off);
        if (type_list != nullptr) {
            uint32_t n = type_list->size;
            if (auto* img = item.GetImage()) {  // clamp size to the mmap
                const auto* img_end =
                    reinterpret_cast<const uint8_t*>(img->data()) + img->len();
                const auto* list0 =
                    reinterpret_cast<const uint8_t*>(type_list->list);
                size_t maxn = list0 <= img_end
                                  ? static_cast<size_t>(img_end - list0) /
                                        sizeof(type_list->list[0])
                                  : 0;
                if (n > maxn) n = static_cast<uint32_t>(maxn);
            }
            interfaces.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                interfaces.push_back(
                    type_names[type_list->list[i].type_idx]);
            }
        }
    }
}

// DAD: decompile.py:269 DvClass.__init__ — supplies metadata used by
// get_source() to emit the package / class header / interface list.
std::optional<dexkit::dad::IDexCodeSource::ClassInfo>
DexItemCodeSource::GetClassInfo(std::string_view class_descriptor) {
    auto [item, type_idx] = core_.GetClassDeclaredPair(class_descriptor);
    if (item == nullptr) return std::nullopt;
    uint32_t class_def_idx = item->GetTypeDefIdx(type_idx);
    if (class_def_idx == dex::kNoIndex) return std::nullopt;

    const auto& reader = item->GetReader();
    const auto& type_names = item->GetTypeNames();
    const auto class_defs = reader.ClassDefs();
    if (class_def_idx >= class_defs.size()) return std::nullopt;
    const auto& cdef = class_defs[class_def_idx];

    ClassInfo info;
    info.dex_id = item->GetDexId();
    info.type_idx = type_idx;
    info.access_flags = cdef.access_flags;
    ReadSupertypes(*item, cdef, info.superclass, info.interfaces);
    // Field ordering: DAD's DvClass emits static fields first, then instance
    // fields, in ClassData declaration order. DexItem's `class_field_ids`
    // doesn't preserve that grouping — re-derive it from ClassData.
    auto fields = ParseClassFieldOrder(*item, cdef);
    info.field_ids.reserve(fields.static_ids.size() + fields.instance_ids.size());
    info.field_ids.insert(info.field_ids.end(),
                          fields.static_ids.begin(), fields.static_ids.end());
    info.field_ids.insert(info.field_ids.end(),
                          fields.instance_ids.begin(), fields.instance_ids.end());

    // Decode static-field initializers (EncodedArray @ static_values_off);
    // both vectors are parallel to field_ids and stay empty for fields with no
    // compile-time init. A value with no Java expression form goes to
    // `field_init_comments` instead of `field_init_texts` (dexllm#64), so the
    // two are disjoint and the renderer picks by which one is non-empty.
    auto init_map = DecodeStaticInitMap(*item, cdef, fields.static_ids, *this,
                                        info.dex_id);
    info.field_init_texts.assign(info.field_ids.size(), std::string{});
    info.field_init_comments.assign(info.field_ids.size(), std::string{});
    for (size_t i = 0; i < info.field_ids.size(); ++i) {
        auto it = init_map.find(info.field_ids[i]);
        if (it == init_map.end()) continue;
        if (it->second.expression) info.field_init_texts[i] = it->second.text;
        else                       info.field_init_comments[i] = it->second.text;
    }
    return info;
}

namespace {

struct SdkSupers {
    std::string_view desc;
    std::string_view supers;  // the superclass, then the interfaces, concatenated
};
// Sorted by descriptor (the generator sorts).
constexpr SdkSupers kSdkHierarchy[] = {
#include "sdk_hierarchy.inc"
};

}  // namespace

// See IDexCodeSource::DirectSupertypes. The loaded dex answers first, as every
// descriptor-keyed lookup does; the SDK catalog answers for the framework.
std::optional<std::vector<std::string>>
DexItemCodeSource::DirectSupertypes(std::string_view desc) {
    auto [item, type_idx] = core_.GetClassDeclaredPair(desc);
    if (item != nullptr) {
        const uint32_t def = item->GetTypeDefIdx(type_idx);
        const auto class_defs = item->GetReader().ClassDefs();
        if (def != dex::kNoIndex && def < class_defs.size()) {
            std::string_view superclass;
            std::vector<std::string_view> interfaces;
            ReadSupertypes(*item, class_defs[def], superclass, interfaces);
            std::vector<std::string> out;
            if (!superclass.empty()) out.emplace_back(superclass);
            out.insert(out.end(), interfaces.begin(), interfaces.end());
            return out;
        }
    }
    const auto* it = std::lower_bound(
        std::begin(kSdkHierarchy), std::end(kSdkHierarchy), desc,
        [](const SdkSupers& m, std::string_view k) { return m.desc < k; });
    if (it == std::end(kSdkHierarchy) || it->desc != desc) return std::nullopt;
    std::vector<std::string> out;
    for (std::string_view rest = it->supers; !rest.empty();) {
        const size_t n = rest.find(';') + 1;
        out.emplace_back(rest.substr(0, n));
        rest.remove_prefix(n);
    }
    return out;
}

// dexllm#125 — see IDexCodeSource::IsStableFinalField. Answered from a per-class
// table built once (the decompiler asks it for every field read, so a linear
// scan per question was an adversarial review's 1000x slowdown on a class of
// 65,000 fields). A field is in the table when the dex declaring its class
// (first-wins, as every descriptor-keyed lookup) declares it FINAL in that
// class's class_data AND no method of the class other than an `<init>` /
// `<clinit>` writes it. ART's verifier lets ANY method of the declaring class
// write the class's own final field (method_verifier.cc, the
// GetDeclaringClass() check on a final put), so ACC_FINAL alone does not make
// a read stable. A write from another class is rejected by ART and is not
// looked for. A field only referenced through the class (inherited) is not
// declared there and answers false.
bool DexItemCodeSource::IsStableFinalField(std::string_view cls, std::string_view name,
                                     std::string_view type) {
    std::shared_ptr<const std::unordered_set<std::string>> stable;
    {
        std::lock_guard lock(final_field_mutex_);
        auto it = final_field_cache_.find(std::string(cls));
        if (it != final_field_cache_.end()) stable = it->second;
    }
    if (!stable) {
        auto built = std::make_shared<std::unordered_set<std::string>>();
        auto [item, type_idx] = core_.GetClassDeclaredPair(cls);
        if (item != nullptr) {
            const auto& reader = item->GetReader();
            const auto& strings = item->GetStrings();
            const auto& type_names = item->GetTypeNames();
            const auto field_ids = reader.FieldIds();
            const auto method_ids = reader.MethodIds();
            const auto& flags = item->GetFieldAccessFlags();
            const auto& declared = item->GetFieldAccessFlagsDeclared();
            std::unordered_set<uint32_t> finals;
            for (uint32_t fidx : item->GetClassFieldIds(type_idx)) {
                if (fidx < field_ids.size() && fidx < flags.size() &&
                    fidx < declared.size() && declared[fidx] &&
                    (flags[fidx] & dex::kAccFinal) != 0)
                    finals.insert(fidx);
            }
            if (!finals.empty()) {
                for (uint32_t midx : item->GetClassMethodIds(type_idx)) {
                    if (midx >= method_ids.size()) continue;
                    const auto mname = strings[method_ids[midx].name_idx];
                    if (mname == "<init>" || mname == "<clinit>") continue;
                    const dex::Code* code = item->GetMethodCode(midx);
                    if (code == nullptr) continue;
                    const dex::u2* p = code->insns;
                    const dex::u2* end_p = p + code->insns_size;
                    while (p < end_p) {
                        const auto op = static_cast<uint8_t>(*p);
                        const size_t width = GetBytecodeWidth(p);
                        if (width == 0) break;
                        // iput* 0x59-0x5f, sput* 0x67-0x6d: field index in unit 1
                        if (((op >= 0x59 && op <= 0x5f) || (op >= 0x67 && op <= 0x6d)) &&
                            p + 1 < end_p)
                            finals.erase(p[1]);
                        p += width;
                    }
                }
                for (uint32_t fidx : finals) {
                    const auto& f = field_ids[fidx];
                    built->insert(std::string(strings[f.name_idx]) + ":" +
                                  std::string(type_names[f.type_idx]));
                }
            }
        }
        std::lock_guard lock(final_field_mutex_);
        stable = final_field_cache_.emplace(std::string(cls), std::move(built))
                     .first->second;
    }
    return stable->count(std::string(name) + ":" + std::string(type)) != 0;
}

// DAD: decompile.py:367 DvClass.get_source — per-field name + type + access.
// init_text is left empty for now (Phase 1): DvClass emits `Type name;`
// when there's no compile-time initializer, which is valid Java. EncodedValue
// decoding (String/byte/primitive/...) is a deferred follow-up.
dexkit::dad::IDexCodeSource::FieldInfo
DexItemCodeSource::GetFieldInfo(uint16_t dex_id, uint32_t fidx) {
    FieldInfo info;
    DexItem* item = SafeGetDexItem(core_, dex_id);
    if (!item) return info;
    const auto& reader = item->GetReader();
    const auto& strings = item->GetStrings();
    const auto& type_names = item->GetTypeNames();
    const auto field_ids = reader.FieldIds();
    if (fidx >= field_ids.size()) return info;  // external caller index — guarded
    const auto& f = field_ids[fidx];
    info.name = strings[f.name_idx];
    info.type = type_names[f.type_idx];
    const auto& access = item->GetFieldAccessFlags();
    if (fidx < access.size()) info.access_flags = access[fidx];
    return info;
}

// ─── dexllm#127 — proven member-class names ─────────────────────────────────
namespace {

struct SdkMember {
    std::string_view desc;
    std::string_view name;
};
// Sorted by descriptor (the generator sorts; a guard checks it).
constexpr SdkMember kSdkMembers[] = {
#include "sdk_member_classes.inc"
};

std::string_view SdkMemberName(std::string_view desc) {
    const auto* first = std::begin(kSdkMembers);
    const auto* last = std::end(kSdkMembers);
    const auto* it = std::lower_bound(
        first, last, desc,
        [](const SdkMember& m, std::string_view k) { return m.desc < k; });
    return (it != last && it->desc == desc) ? it->name : std::string_view{};
}

// One element value of a system annotation, read only as far as this needs:
// a STRING / TYPE index, or NULL. Any other kind answers "not read" (kind 0),
// so an annotation shaped in a way this does not expect proves nothing.
struct ElemValue {
    U1 kind = 0;
    uint32_t idx = 0;
};

bool ReadElemValue(const U1*& p, const U1* end, ElemValue& out) {
    if (p >= end) return false;
    const U1 header = *p++;
    const U1 type = header & dex::kEncodedValueTypeMask;
    const size_t nbytes = static_cast<size_t>(header >> dex::kEncodedValueArgShift) + 1;
    switch (type) {
        case dex::kEncodedNull:
        case dex::kEncodedBoolean:
            out.kind = type;
            return true;
        case dex::kEncodedArray:
        case dex::kEncodedAnnotation:
            return false;  // never part of InnerClass / EnclosingClass
        default: {
            if (static_cast<size_t>(end - p) < nbytes) return false;
            const uint64_t v = ReadIntLE(p, end, nbytes);
            out.kind = type;
            out.idx = v > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(v);
            return true;
        }
    }
}

// What a class's own system annotations say about its nesting (dexllm#127,
// dexllm#128). `nested`: it carries an `InnerClass` annotation, which the dex
// format puts on every class declared inside another (member, anonymous or
// local). `inner_name` / `inner_access`: that annotation's `name` (null for an
// anonymous class) and `accessFlags` — the SOURCE-level modifiers, which keep
// `static` / `private` / `protected` where the class_def's own flags cannot.
// `enclosing`: the `EnclosingClass` value. `members`: the `MemberClasses`
// value, the member classes the class itself lists. A local class carries
// `EnclosingMethod` instead, and is nested but not a member. Anything shaped
// in a way this does not expect is simply not read.
struct NestingFacts {
    bool nested = false;
    bool have_inner = false;
    std::string_view inner_name;
    std::optional<uint32_t> inner_access;
    std::string_view enclosing;
    std::vector<std::string_view> members;
    // dexllm#129: the InnerClass `name` is the null value (an anonymous class),
    // and the `EnclosingMethod` value, a method_ids index of the same dex.
    bool inner_name_null = false;
    std::optional<uint32_t> enclosing_method;
};

NestingFacts ReadNestingFacts(DexItem& item, uint32_t type_idx) {
    NestingFacts f;
    const uint32_t cdi = item.GetTypeDefIdx(type_idx);
    const auto& reader = item.GetReader();
    const auto class_defs = reader.ClassDefs();
    if (cdi == dex::kNoIndex || cdi >= class_defs.size()) return f;
    const auto& cdef = class_defs[cdi];
    if (cdef.annotations_off == 0) return f;
    const MemMap* img = item.GetImage();
    if (img == nullptr) return f;
    const U1* base = reinterpret_cast<const U1*>(img->data());
    const U1* end = base + img->len();
    // An offset is resolved against the reader's own base, as everything here.
    auto at = [&](uint32_t off) -> const U1* {
        const U1* q = reader.dataPtr<U1>(off);
        return (q != nullptr && q >= base && q < end) ? q : nullptr;
    };
    const U1* dir = at(cdef.annotations_off);
    if (dir == nullptr ||
        static_cast<size_t>(end - dir) < sizeof(dex::AnnotationsDirectoryItem)) {
        return f;
    }
    uint32_t set_off;
    std::memcpy(&set_off, dir, sizeof(set_off));  // class_annotations_off
    if (set_off == 0) return f;
    const U1* set = at(set_off);
    if (set == nullptr || static_cast<size_t>(end - set) < sizeof(uint32_t)) return f;
    uint32_t n;
    std::memcpy(&n, set, sizeof(n));
    if (n > static_cast<size_t>(end - set - sizeof(uint32_t)) / sizeof(uint32_t)) return f;

    const auto& strings = item.GetStrings();
    const auto& type_names = item.GetTypeNames();
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t item_off;
        std::memcpy(&item_off, set + sizeof(uint32_t) + i * sizeof(uint32_t),
                    sizeof(item_off));
        const U1* p = at(item_off);
        if (p == nullptr || *p++ != dex::kVisibilitySystem) continue;
        const uint32_t ann_type = ReadULeb128(p, end);
        if (ann_type >= type_names.size()) continue;
        const std::string_view atype = type_names[ann_type];
        const bool is_inner = atype == "Ldalvik/annotation/InnerClass;";
        const bool is_enclosing = atype == "Ldalvik/annotation/EnclosingClass;";
        const bool is_members = atype == "Ldalvik/annotation/MemberClasses;";
        const bool is_enc_method = atype == "Ldalvik/annotation/EnclosingMethod;";
        if (!is_inner && !is_enclosing && !is_members && !is_enc_method) continue;
        if (is_inner) f.nested = true;
        const uint32_t nelem = ReadULeb128(p, end);
        for (uint32_t e = 0; e < nelem && p < end; ++e) {
            const uint32_t name_idx = ReadULeb128(p, end);
            if (name_idx >= strings.size()) break;
            const std::string_view ename = strings[name_idx];
            if (is_members) {
                // `value` is an encoded_array of TYPE values, the one shape
                // read here that ReadElemValue declines. It is the only
                // element MemberClasses has, so a misread ends the walk.
                if (ename != "value" || p >= end ||
                    (*p & dex::kEncodedValueTypeMask) != dex::kEncodedArray) {
                    break;
                }
                ++p;
                const uint32_t count = ReadULeb128(p, end);
                for (uint32_t k = 0; k < count && p < end; ++k) {
                    ElemValue v;
                    if (!ReadElemValue(p, end, v)) break;
                    if (v.kind == dex::kEncodedType && v.idx < type_names.size()) {
                        f.members.push_back(type_names[v.idx]);
                    }
                }
                break;
            }
            ElemValue v;
            if (!ReadElemValue(p, end, v)) break;
            if (is_inner && ename == "name") {
                if (v.kind == dex::kEncodedString && v.idx < strings.size()) {
                    f.inner_name = strings[v.idx];
                    f.have_inner = true;
                } else if (v.kind == dex::kEncodedNull) {
                    f.inner_name_null = true;
                }
            } else if (is_inner && ename == "accessFlags") {
                if (v.kind == dex::kEncodedInt) f.inner_access = v.idx;
            } else if (is_enclosing && ename == "value") {
                if (v.kind == dex::kEncodedType && v.idx < type_names.size()) {
                    f.enclosing = type_names[v.idx];
                }
            } else if (is_enc_method && ename == "value") {
                if (v.kind == dex::kEncodedMethod &&
                    v.idx < item.GetReader().MethodIds().size()) {
                    f.enclosing_method = v.idx;
                }
            }
        }
    }
    return f;
}

// The name is PROVEN when the InnerClass annotation names the class N and an
// EnclosingClass annotation names `Outer`, with `desc` spelled exactly
// `Outer$N`.
bool IsProvenMember(const NestingFacts& f, std::string_view desc) {
    if (!f.have_inner || f.inner_name.empty() || f.enclosing.size() < 3) return false;
    // A descriptor segment may contain no `/`, but a crafted InnerClass name
    // can, and then `Outer$x/Y` would "prove" a member named `x/Y`.
    if (f.inner_name.find('/') != std::string_view::npos) return false;
    // desc == enclosing minus ';' + '$' + name + ';'
    const size_t outer_len = f.enclosing.size() - 1;
    if (desc.size() != outer_len + 1 + f.inner_name.size() + 1) return false;
    return desc.compare(0, outer_len, f.enclosing.substr(0, outer_len)) == 0 &&
           desc[outer_len] == '$' &&
           desc.compare(outer_len + 1, f.inner_name.size(), f.inner_name) == 0;
}

std::pair<std::string, bool> ProvenMemberName(DexItem& item, uint32_t type_idx,
                                              std::string_view desc) {
    const NestingFacts f = ReadNestingFacts(item, type_idx);
    if (!IsProvenMember(f, desc)) return {"", f.nested};
    return {std::string{f.inner_name}, true};
}

}  // namespace

// dexllm#127 — see IDexCodeSource::MemberClass. The dex that declares the
// class (first-wins, as every descriptor-keyed lookup) decides from its own
// annotations; a class no loaded dex declares is decided by the SDK catalog,
// whose every entry is a member (the catalog has no anonymous or local
// classes). A class a dex declares WITHOUT the annotations is top-level, even
// when the SDK has a class of that name: the dex's copy is the one being read.
dexkit::dad::MemberClassInfo DexItemCodeSource::MemberClass(std::string_view class_descriptor) {
    std::lock_guard lock(member_class_mutex_);
    auto it = member_class_cache_.find(std::string(class_descriptor));
    if (it == member_class_cache_.end()) {
        std::pair<std::string, bool> known;
        auto [item, type_idx] = core_.GetClassDeclaredPair(class_descriptor);
        if (item != nullptr) {
            known = ProvenMemberName(*item, type_idx, class_descriptor);
        } else {
            const std::string_view sdk = SdkMemberName(class_descriptor);
            known = {std::string{sdk}, !sdk.empty()};
        }
        it = member_class_cache_.emplace(std::string(class_descriptor), std::move(known))
                 .first;
    }
    return {it->second.first, it->second.second};
}

// dexllm#128 — see IDexCodeSource::NestedMemberClasses. Both sides must agree:
// the outer class LISTS the member (MemberClasses), and the member's own dex
// PROVES it is `outer$Name` declared in `outer` (InnerClass + EnclosingClass)
// and says its source modifiers (accessFlags). A member no loaded dex declares
// has no body to nest, so the SDK catalog is not consulted here.
std::vector<dexkit::dad::NestedMember>
DexItemCodeSource::NestedMemberClasses(std::string_view outer) {
    std::vector<dexkit::dad::NestedMember> out;
    if (outer.size() < 3 || outer.front() != 'L' || outer.back() != ';') return out;
    auto [item, type_idx] = core_.GetClassDeclaredPair(outer);
    if (item == nullptr) return out;
    const NestingFacts outer_facts = ReadNestingFacts(*item, type_idx);
    std::unordered_set<std::string_view> seen;
    for (std::string_view m : outer_facts.members) {
        if (!seen.insert(m).second) continue;
        auto [mitem, mtype] = core_.GetClassDeclaredPair(m);
        if (mitem == nullptr) continue;
        const NestingFacts f = ReadNestingFacts(*mitem, mtype);
        if (!IsProvenMember(f, m) || f.enclosing != outer || !f.inner_access) continue;
        out.push_back({std::string{m}, std::string{f.inner_name}, *f.inner_access});
    }
    return out;
}

// dexllm#129 — see IDexCodeSource::AnonymousClass. Every condition below is a
// reason the `new Base(args) { body }` rendering would assert something the
// bytecode does not say, so each one that fails leaves the class rendered as
// it always was: `new Outer$1(args)` plus its own decompile_class.
std::optional<dexkit::dad::AnonymousClassInfo>
DexItemCodeSource::AnonymousClass(std::string_view desc) {
    {
        std::lock_guard lock(anonymous_mutex_);
        auto it = anonymous_cache_.find(std::string(desc));
        if (it != anonymous_cache_.end()) return it->second;
    }
    std::optional<dexkit::dad::AnonymousClassInfo> result = ComputeAnonymousClass(desc);
    std::lock_guard lock(anonymous_mutex_);
    return anonymous_cache_.emplace(std::string(desc), std::move(result)).first->second;
}

namespace {

// A class a Java source can NAME: not anonymous, not local. A class no loaded
// dex declares is a framework or library class, and is nameable.
bool IsNameable(dexkit::DexKit& core, std::string_view desc) {
    auto [item, type_idx] = core.GetClassDeclaredPair(desc);
    if (item == nullptr) return true;
    const NestingFacts f = ReadNestingFacts(*item, type_idx);
    return !f.nested || IsProvenMember(f, desc);
}

}  // namespace

std::optional<dexkit::dad::AnonymousClassInfo>
DexItemCodeSource::ComputeAnonymousClass(std::string_view desc) {
    if (desc.size() < 3 || desc.front() != 'L' || desc.back() != ';') return std::nullopt;
    auto [item, type_idx] = core_.GetClassDeclaredPair(desc);
    if (item == nullptr) return std::nullopt;
    // Anonymous: an InnerClass whose `name` is null, enclosed by a method or a
    // class (a class initializer or a field initializer has no method).
    const NestingFacts f = ReadNestingFacts(*item, type_idx);
    if (!f.nested || !f.inner_name_null) return std::nullopt;
    const uint16_t dex_id = static_cast<uint16_t>(item->GetDexId());
    std::string enclosing_method;
    std::string enclosing_class;
    if (f.enclosing_method) {
        const auto t = GetMethodRefTriple(dex_id, *f.enclosing_method);
        enclosing_class = std::string(t[0]);
        enclosing_method = enclosing_class + "->" + std::string(t[1]) + std::string(t[2]);
    } else if (!f.enclosing.empty()) {
        enclosing_class = std::string(f.enclosing);
    } else {
        return std::nullopt;
    }
    // A class enclosing itself would be written inside its own body.
    if (enclosing_class == desc) return std::nullopt;

    auto info = GetClassInfo(desc);
    if (!info) return std::nullopt;
    constexpr uint32_t kNotAClass = 0x200 | 0x400 | 0x2000 | 0x4000;  // iface abstract anno enum
    if ((info->access_flags & kNotAClass) != 0) return std::nullopt;
    // `new Base() {}` names ONE type: the superclass, or the single interface
    // of a class that extends Object. A Java anonymous class has no other shape.
    dexkit::dad::AnonymousClassInfo out;
    out.descriptor = std::string(desc);
    const std::string_view super = info->superclass;
    if (super.empty()) return std::nullopt;
    if (super == "Ljava/lang/Object;" && info->interfaces.size() == 1) {
        out.base = std::string(info->interfaces[0]);
    } else if (info->interfaces.empty()) {
        out.base = std::string(super);
    } else {
        return std::nullopt;
    }
    if (!IsNameable(core_, out.base)) return std::nullopt;
    out.site_this_nameable = IsNameable(core_, enclosing_class);

    // Exactly one constructor, whose body only hands its parameters to fields
    // of this class and to ONE superclass constructor call.
    const auto& reader = item->GetReader();
    const auto method_ids = reader.MethodIds();
    const auto field_ids = reader.FieldIds();
    const auto& strings = item->GetStrings();
    const auto& type_names = item->GetTypeNames();
    std::optional<uint32_t> ctor;
    for (uint32_t midx : item->GetClassMethodIds(type_idx)) {
        if (midx >= method_ids.size()) return std::nullopt;
        if (strings[method_ids[midx].name_idx] != "<init>") continue;
        if (ctor) return std::nullopt;
        ctor = midx;
    }
    if (!ctor) return std::nullopt;
    const dex::Code* code = item->GetMethodCode(*ctor);
    if (code == nullptr || code->ins_size == 0 || code->ins_size > code->registers_size) {
        return std::nullopt;
    }
    const auto params = dad::ParseParamsType(GetMethodProto(dex_id, *ctor));
    const uint32_t this_reg = code->registers_size - code->ins_size;
    // reg -> parameter index, for the FIRST register of each parameter.
    std::unordered_map<uint32_t, uint32_t> param_at;
    std::vector<uint32_t> width(params.size());
    {
        uint32_t r = this_reg + 1;
        for (uint32_t i = 0; i < params.size(); ++i) {
            width[i] = dad::GetTypeSize(params[i]);
            param_at[r] = i;
            r += width[i];
        }
        if (r != code->registers_size) return std::nullopt;
    }
    out.captured_field.assign(params.size(), {});
    std::vector<bool> used(params.size(), false);
    bool super_called = false;
    const dex::u2* p = code->insns;
    const dex::u2* end_p = p + code->insns_size;
    while (p < end_p) {
        const auto op = static_cast<uint8_t>(*p);
        const size_t w = GetBytecodeWidth(p);
        if (w == 0 || p + w > end_p) return std::nullopt;
        if (op == 0x0e) {                    // return-void, and nothing after it
            if (p + w != end_p || !super_called) return std::nullopt;
        } else if (op == 0x00) {             // nop — a payload is not expected here
            if (*p != 0) return std::nullopt;
        } else if (op >= 0x59 && op <= 0x5f) {  // iput* vA, vB, field@CCCC
            const uint32_t a = (*p >> 8) & 0xF, b = (*p >> 12) & 0xF, fidx = p[1];
            auto it = param_at.find(a);
            if (b != this_reg || it == param_at.end() || used[it->second]) return std::nullopt;
            if (fidx >= field_ids.size() || field_ids[fidx].class_idx != type_idx) {
                return std::nullopt;
            }
            // A captured value is final: a field the site (or anything) can
            // write after construction would not hold what the site passed.
            const auto& facc = item->GetFieldAccessFlags();
            const auto& fdecl = item->GetFieldAccessFlagsDeclared();
            if (fidx >= facc.size() || fidx >= fdecl.size() || !fdecl[fidx] ||
                (facc[fidx] & dex::kAccFinal) == 0) {
                return std::nullopt;
            }
            const std::string_view fname = strings[field_ids[fidx].name_idx];
            for (const auto& c : out.captured_field) {
                if (c == fname) return std::nullopt;  // one field, one parameter
            }
            used[it->second] = true;
            out.captured_field[it->second] = std::string(fname);
        } else if (op == 0x70 || op == 0x76) {  // invoke-direct[/range]
            if (super_called) return std::nullopt;
            super_called = true;
            const uint32_t midx = p[1];
            if (midx >= method_ids.size() ||
                strings[method_ids[midx].name_idx] != "<init>" ||
                type_names[method_ids[midx].class_idx] != super) {
                return std::nullopt;
            }
            std::vector<uint32_t> regs;
            if (op == 0x70) {
                const uint32_t count = (*p >> 12) & 0xF;
                const uint32_t cdef = p[2];
                const uint32_t all[5] = {cdef & 0xF, (cdef >> 4) & 0xF, (cdef >> 8) & 0xF,
                                         (cdef >> 12) & 0xF, (*p >> 8) & 0xFu};
                if (count > 5) return std::nullopt;
                regs.assign(all, all + count);
            } else {
                const uint32_t count = (*p >> 8) & 0xFF, first = p[2];
                for (uint32_t k = 0; k < count; ++k) regs.push_back(first + k);
            }
            if (regs.empty() || regs[0] != this_reg) return std::nullopt;
            out.super_params = dad::ParseParamsType(GetMethodProto(dex_id, midx));
            for (size_t k = 1; k < regs.size();) {
                auto it = param_at.find(regs[k]);
                if (it == param_at.end() || used[it->second]) return std::nullopt;
                const uint32_t pi = it->second;
                if (width[pi] == 2 && (k + 1 >= regs.size() || regs[k + 1] != regs[k] + 1)) {
                    return std::nullopt;
                }
                // In parameter order: the site evaluates its arguments in
                // that order, and `new Base(a, b)` must not reorder them.
                if (!out.super_args.empty() && pi < out.super_args.back()) return std::nullopt;
                used[pi] = true;
                out.super_args.push_back(pi);
                k += width[pi];
            }
        } else {
            return std::nullopt;  // any other work: not a plain anonymous constructor
        }
        p += w;
    }
    if (!super_called || p != end_p) return std::nullopt;

    // The one construction site, and NO other use of the type. Once the
    // class is written inline it has no name, so nothing else may need one:
    // a cast or `instanceof` naming it, an access to a member only it
    // declares (a Kotlin continuation's `label` / `L$0` through a local), a
    // field or signature of its type. Counted in the enclosing class only:
    // Java can name an anonymous class nowhere else, though a shrinker could.
    int sites = 0;
    // The members the class itself declares: one of them used from outside
    // needs the class's own type, while an inherited one is the base's too.
    std::unordered_set<std::string> own;
    for (uint32_t midx : item->GetClassMethodIds(type_idx)) {
        own.insert("m:" + std::string(strings[method_ids[midx].name_idx]) +
                   GetMethodProto(dex_id, midx));
    }
    for (uint32_t fidx : info->field_ids) {
        auto fi = GetFieldInfo(dex_id, fidx);
        own.insert("f:" + std::string(fi.name) + ":" + std::string(fi.type));
    }
    auto names_it = [&](std::string_view t) {
        while (!t.empty() && t.front() == '[') t.remove_prefix(1);
        return t == desc;
    };
    {
        auto ec = GetClassInfo(enclosing_class);
        if (!ec) return std::nullopt;
        for (uint32_t fidx : ec->field_ids) {
            if (names_it(GetFieldInfo(ec->dex_id, fidx).type)) return std::nullopt;
        }
    }
    for (const auto& loc : LocateClassMethods(enclosing_class)) {
        for (const auto& t : dad::ParseParamsType(GetMethodProto(loc.dex_id, loc.method_idx))) {
            if (names_it(t)) return std::nullopt;
        }
        const std::string proto = GetMethodProto(loc.dex_id, loc.method_idx);
        if (names_it(std::string_view(proto).substr(proto.rfind(')') + 1))) return std::nullopt;
        const dex::Code* c = GetMethodCode(loc.dex_id, loc.method_idx);
        if (c == nullptr) continue;
        DexItem* mitem = SafeGetDexItem(core_, loc.dex_id);
        if (mitem == nullptr) continue;
        const auto& mtypes = mitem->GetTypeNames();
        const auto mfields = mitem->GetReader().FieldIds();
        const dex::u2* q = c->insns;
        const dex::u2* qend = q + c->insns_size;
        bool here = false;
        int news = 0;
        while (q < qend) {
            const size_t w = GetBytecodeWidth(q);
            if (w == 0 || q + w > qend) break;
            const auto op = static_cast<uint8_t>(*q);
            const uint32_t idx = w >= 2 ? q[1] : 0;
            if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) ||
                op == 0xfa || op == 0xfb) {               // invoke*
                const auto t = GetMethodRefTriple(loc.dex_id, idx);
                if (t[0] == desc) {
                    if (t[1] == "<init>" && (op == 0x70 || op == 0x76)) {
                        ++sites;
                        here = true;
                    } else if (own.count("m:" + std::string(t[1]) + std::string(t[2]))) {
                        return std::nullopt;
                    }
                }
            } else if (op >= 0x52 && op <= 0x6d) {       // iget* / iput* / sget* / sput*
                if (idx < mfields.size() && mfields[idx].class_idx < mtypes.size() &&
                    names_it(mtypes[mfields[idx].class_idx])) {
                    const auto fr = GetFieldRefTriple(loc.dex_id, idx);
                    if (own.count("f:" + std::string(fr[1]) + ":" + std::string(fr[2]))) {
                        return std::nullopt;
                    }
                }
            } else if (op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22 ||
                       op == 0x23 || op == 0x24 || op == 0x25) {  // type operands
                if (idx < mtypes.size() && names_it(mtypes[idx])) {
                    if (op != 0x22) return std::nullopt;   // only `new-instance`
                    ++news;
                }
            }
            q += w;
        }
        if (news > 1) return std::nullopt;
        if (here) {
            out.site = std::string(GetMethodClassName(loc.dex_id, loc.method_idx)) + "->" +
                       std::string(GetMethodName(loc.dex_id, loc.method_idx)) +
                       GetMethodProto(loc.dex_id, loc.method_idx);
        }
    }
    if (sites != 1) return std::nullopt;
    if (!enclosing_method.empty() && out.site != enclosing_method) return std::nullopt;
    return out;
}

}  // namespace dexkit::ext
