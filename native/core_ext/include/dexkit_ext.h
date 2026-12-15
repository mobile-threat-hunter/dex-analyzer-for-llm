// dexkit_ext.h — thin extension over dexkit::DexKit that exposes data
// to the in-process DexKit-DAD decompiler and (future) Android API analysis.

#pragma once

#include "invoke_args.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "api_ref.h"
#include "dexkit.h"  // upstream LuckyPray DexKit

namespace dexkit::ext {

// Per-dex O(1) target-resolution index for the caller reverse-index path
// (CollectApiCallers). Replaces the per-call O(num_types)+O(num_methods) linear
// scans (FindTypeIdx/FindMethodIdx) with hash lookups. Dex type_ids are unique by
// descriptor and method_ids unique+ascending by (class,name,proto) — enforced by
// the structural verifier even in lenient mode — so each lookup is exact and the
// ascending per-class method list preserves FindMethodIdx's first-match contract
// (byte-identical resolution). Built lazily; empty (indices unbuilt) until then.
struct ApiResolveIndex {
    std::unordered_map<std::string_view, uint32_t> type_to_idx;  // type_name → type_idx
    std::unordered_map<uint32_t, std::vector<uint32_t>>
        class_methods;  // class_idx → ascending method_idxs (all refs, not just declared)
};

// Lightweight container probe — identifies a file by content (dex magic + zip
// central directory / PK signature), NOT by its extension. Lets callers verify
// a disguised .apk (wrong/absent extension) before loading, the way a malware
// analyst inspects the magic bytes rather than trusting the filename.
struct ContainerInfo {
    std::string format;         // "dex" | "zip" | "unknown"
    bool has_manifest = false;  // AndroidManifest.xml present (zip only)
    bool is_apk = false;        // zip container that carries an AndroidManifest.xml
    int dex_count = 0;          // sequential classes*.dex (zip) or 1 (raw .dex)
    // The path the fields above describe. Identify() echoes its argument;
    // SourceInfo() names which of a session's sources the row is about. A probe
    // result that cannot say what it probed names an unnamed one of N —
    // dexllm#26's lesson for extract_dex, applied to the same shape of data.
    // LAST, like DexVerifyStatus::source: provenance follows the verdict.
    std::string source;
    // dexllm#119: the source was handed over as BYTES, so `source` is the
    // caller's label rather than a path — nothing can be re-read from it.
    bool in_memory = false;
};

// dexllm#119/#120 — how a dex the gate rejects affects the dexes after it.
//
// ART opens a zip's classes.dex, classes2.dex, ... in order and STOPS at the
// first one it cannot open, keeping the ones before it (DexFileLoader::Open +
// OatFileManager::OpenDexFilesFromOat, android-16.0.0_r4), and it opens each
// element of a class path on its own (DexPathList.makeDexElements suppresses a
// failed element). A file whose header is not a v41 container yields ONE dex.
//
//   Isolated (default): every dex is judged on its own and every dex that
//     verifies loads — the analyst sees everything the gate can vouch for.
//   Runtime: only the dexes ART's open would produce load — the device's view.
//
// Both modes compute DexVerifyStatus::art_open the same way; they differ only in
// whether a dex with art_open == false is loaded.
enum class LoadMode { Isolated, Runtime };
// "isolated" | "runtime"; throws std::invalid_argument on anything else.
[[nodiscard]] LoadMode ParseLoadMode(const std::string& mode);
[[nodiscard]] const char* LoadModeName(LoadMode mode);

// An owned copy of caller bytes, for LoadInput (dexllm#119). Throws
// std::invalid_argument past 4 GiB - 1 (MemMap's length is uint32_t, and a
// truncated image would be a different file); an empty buffer gives an empty,
// not-ok image, which the loader reports as "empty".
[[nodiscard]] std::unique_ptr<dexkit::MemMap> OwnedImageCopy(const uint8_t* data,
                                                             size_t len);

// One construction source (dexllm#119). Exactly one of three shapes:
//   * `image` null and `dex_images` empty — `source` is a PATH, read from disk;
//   * `image` set — the bytes of one file (a zip/apk or a bare .dex), sniffed
//     by content exactly like a path; `source` is the caller's label;
//   * `dex_images` non-empty — an explicit dex list, in load order, each with
//     the entry name it reports; one source, one multidex sequence.
// The session OWNS every image (moved in), so the caller's buffer is free to go.
struct LoadInput {
    std::string source;
    std::unique_ptr<dexkit::MemMap> image;
    std::vector<std::pair<std::string, std::unique_ptr<dexkit::MemMap>>> dex_images;
};

// Per-dex structural-verification verdict (DexVerifier at the load boundary).
// A rejected dex is never handed to the core, so it contributes no
// classes/methods; `reason` names the first structural violation (ART
// DexFileVerifier-style). `name` is the source entry (e.g. "classes2.dex") or
// the file path for a raw .dex.
//
// One verdict per LOGICAL dex, not per file (dexllm#25): a concatenated /
// packer-dump container is split by the core into several logical dexes over one
// image, and each is verified on its own slice — so such a source contributes
// several rows that share a `name` and are told apart by `dex_id` (and by
// `extract_dex(dex_id)["offset"]`). `dex_id` is the real dex_id an accepted dex
// gets in the loaded session; a rejected one is -1 and never occupies an id.
struct DexVerifyStatus {
    int dex_id = 0;
    std::string name;
    bool valid = true;
    std::string reason;         // empty when valid
    std::string source;         // the constructor argument this dex came from
    // dexllm#112: what a LENIENT verify accepted that ART's DexFileVerifier
    // rejects (empty for a rejected row). `valid` says
    // the dex is safe to analyse; this says where it is not one ART would load.
    // Since dexllm#120 a header checksum that does not match is reported here
    // too, in either mode: ART checks it on open, the gate deliberately does not.
    std::vector<std::string> art_deviations;
    // dexllm#120: whether ART's open of this SOURCE would produce this dex —
    // sequence-aware, so a dex after the first one ART cannot open is false even
    // when it verifies. Computed from the checks this port runs (the lenient
    // verdict, art_deviations, the checksum, the sequence rule), so `true` means
    // "no check dexllm runs says ART would refuse it", not a proof.
    bool art_open = false;
};

// dexllm#120 — whether a session is the whole of what it was given, and whether
// it is what the device would load. Derived from VerifyReport(), so the two
// cannot disagree.
struct LoadStatus {
    std::string mode;          // "isolated" | "runtime"
    bool complete = true;      // no dex the loader considered was left out
    bool matches_art = true;   // loaded set == the art_open set
    int loaded_dex_count = 0;
    std::vector<DexVerifyStatus> rejected;  // every valid == false row
};

// Where a loaded dex came from. `name` alone cannot answer that: it is the file
// path for a bare .dex but only the entry name for a zip member, so two sources
// in one session both report "classes.dex" with nothing to tell them apart.
//
// `source` is the path handed to the constructor and `entry` the member inside
// it (empty when the source IS the dex). `offset` is nonzero only for a
// concatenated / packer-dump container, which the core splits into several
// LOGICAL dexes sharing one image — so one source can back several dex_ids, and
// this is keyed by dex_id rather than by source for exactly that reason.
struct DexOrigin {
    int dex_id = -1;
    std::string source;
    std::string entry;
    // Byte offset of this logical dex within the thing it was READ FROM — the
    // decompressed `entry` when `entry` is non-empty, otherwise the file at
    // `source`. NOT an offset into `source` for a zip member: a packer apk
    // whose classes.dex is two concatenated dexes yields entry="classes.dex"
    // AND a nonzero offset, and slicing the .apk at that offset is garbage.
    // (Read-from, not "within the loaded image": when a sibling logical dex
    // fails verification the survivors are copied into images of their own, and
    // this stays the offset in the original container either way.)
    uint32_t offset = 0;
    uint32_t size = 0;    // its own header->file_size
};

// Type-reference xref: everywhere a type appears in a SIGNATURE position (not a
// call/instruction). Each list holds full member descriptors.
struct TypeReferences {
    std::vector<std::string> fields;             // fields declared OF this type
    std::vector<std::string> methods_returning;  // methods that RETURN this type
    std::vector<std::string> methods_with_param; // methods that TAKE it as a param
};

class DexKitExt {
public:
    // Content-based probe; performs no load. Safe on any path. Returns
    // format=="unknown" when the file is missing/empty or is neither a raw
    // .dex nor a valid zip/apk container.
    static ContainerInfo Identify(const std::string& path);

    // Load-free structural verification — the verify() sibling of Identify().
    // Runs the DexVerifier over a path's dex(es) WITHOUT constructing/loading a
    // DexKit, returning one DexVerifyStatus per dex (a bare .dex → one entry; a
    // zip/apk → one per classes*.dex, in order). NEVER throws: a verification
    // failure, an unopenable path, or a non-dex/non-container file is reported
    // as a valid==false verdict with a reason (the identify() non-throwing
    // posture). For a loadable source the verdicts are byte-identical to what
    // VerifyReport() records after construction of DexKit(path) — same VerifyDex
    // call, same dex_id assignment (accepted dexes get a running 0-based id,
    // rejected/undecompressible get -1). `check_insns` as in the constructor's
    // !lenient (false = the lenient pass: VerifyInsns skipped, value strings out
    // of order accepted and reported — see VerifyDex).
    static std::vector<DexVerifyStatus> Verify(const std::string& path,
                                               bool check_insns = true,
                                               LoadMode mode = LoadMode::Isolated);

    // dexllm#119 — the same two probes over bytes the caller already holds.
    // `source` is a label echoed into every row. Same rules, same rows: a buffer
    // and a file holding the same bytes give identical answers.
    static ContainerInfo IdentifyBytes(const uint8_t* data, size_t len,
                                       const std::string& source);
    static std::vector<DexVerifyStatus> VerifyBytes(const uint8_t* data, size_t len,
                                                    const std::string& source,
                                                    bool check_insns = true,
                                                    LoadMode mode = LoadMode::Isolated);

    // `lenient` runs the load-time verifier's lenient pass (VerifyInsns off, so a
    // runtime-dumped, partially-decrypted dex with garbage method bodies but valid
    // structure still loads; a post-build string edit — an unsorted string table,
    // a stale UTF-16 length — accepted and reported, dexllm#112) — see VerifyDex's `check_insns`.
    explicit DexKitExt(const std::string& apk_path, bool lenient = false,
                       LoadMode mode = LoadMode::Isolated);

    // Multi-source load with PRIORITY BY ORDER. Each source (a raw .dex or a
    // zip/apk) is verified and loaded in turn, so sources earlier in the list get
    // lower dex_ids. Because class resolution is first-wins (lowest dex_id), the
    // FIRST source wins a class-descriptor collision — load a runtime-decrypted /
    // dumped dex BEFORE the original apk to make the unpacked class win (mirrors
    // ART, where the packer orders the decrypted dex first). apk_path() reports
    // the first source. `lenient` as above.
    //
    // dexllm#119: a source that yields no dex is a valid == false row, not an
    // error, so one bad file does not cost the others (ART's class path does the
    // same). Throws only when NO source yields a dex — with that source's own
    // message when there is exactly one.
    explicit DexKitExt(const std::vector<std::string>& sources, bool lenient = false,
                       LoadMode mode = LoadMode::Isolated);

    // dexllm#119 — the general form: paths, in-memory files and explicit dex
    // lists, in load order. The two constructors above build one of these.
    explicit DexKitExt(std::vector<LoadInput> inputs, bool lenient = false,
                       LoadMode mode = LoadMode::Isolated);

    ~DexKitExt();

    DexKitExt(const DexKitExt&) = delete;
    DexKitExt& operator=(const DexKitExt&) = delete;

    // Lazy-construct + return the IDexCodeSource adapter for the Decompiler.
    // Lifetime: same as this DexKitExt instance.
    class DexItemCodeSource& GetCodeSource();

    [[nodiscard]] int DexCount() const;
    [[nodiscard]] const std::string& GetApkPath() const { return apk_path_; }
    // The source list this instance was constructed from (for rebuild-with-dumps).
    [[nodiscard]] const std::vector<std::string>& GetSources() const { return sources_; }

    // Structural-verification report, one entry per dex the loader considered.
    // Rejected dexes (valid==false) were screened out at the load boundary with
    // a specific reason and never reached the core.
    [[nodiscard]] const std::vector<DexVerifyStatus>& VerifyReport() const {
        return verify_status_;
    }

    // What each construction source WAS, probed once at load — one entry per
    // GetSources() entry, in the same order (dexllm#42).
    //
    // A session-bound answer must be a fact about the SESSION. Re-probing the
    // path at call time reports `format: "unknown", dex_count: 0` once the file
    // is gone — and 0 is the documented "resources-only container, nothing to
    // analyse" sentinel — for a session that is entirely fine. A dump in a temp
    // directory is exactly the shape `add_dumped_dexes` exists for, so the file
    // outliving the session is the norm there, not an edge case.
    [[nodiscard]] const std::vector<ContainerInfo>& SourceInfo() const {
        return source_info_;
    }

    // dexllm#120 — see LoadStatus.
    [[nodiscard]] LoadStatus GetLoadStatus() const;
    [[nodiscard]] LoadMode GetLoadMode() const { return mode_; }

    // Locate which dex_id defines the given class descriptor; -1 if not declared
    // in any loaded dex (i.e. external Android API or app-external reference).
    [[nodiscard]] int LocateClassDex(std::string_view class_descriptor) const;

    // L8 — class/method enumeration for DAD-aligned decompilation drivers
    // (replaces androguard's AnalyzeAPK→get_classes / cls.get_methods walk).
    // Returns descriptors of every class defined in any loaded dex, in
    // type-id order. External-only refs (no class_def in any dex) excluded.
    [[nodiscard]] std::vector<std::string> ListClasses() const;

    // Every class_def of every loaded dex as a ClassHeader (identity, dex_id,
    // class_idx, access flags, declared superclass + interfaces), in the same
    // order ListClasses() enumerates. A descriptor declared in several dexes
    // appears once PER DECLARATION with its own dex_id, exactly as ListClasses
    // repeats it (dexllm#45) — the caller decides first-wins. Reads only the
    // class_def and its type_list; no class_data is decoded.
    [[nodiscard]] std::vector<ClassHeader> ListClassHeaders() const;

    // Every distinct string the app loads as a VALUE — a `const-string`/
    // `const-string/jumbo` (0x1a/0x1b) bytecode operand, or a static-field
    // EncodedValue VALUE_STRING (0x17, incl. nested in arrays). Raw MUTF-8,
    // deduplicated; the caller decodes to UTF-8. Excludes identifier/metadata
    // strings (type descriptors, method/field names, shorty, source files, debug
    // names) that make up most of the raw pool — the foundation for static IOC /
    // C2 extraction without package denoising. Strings come from each DexItem's
    // string pool (process-lifetime), copied to owned std::string here so the
    // result outlives the call. (Annotation-embedded 0x17 omitted: framework
    // metadata, never an app data value.)
    [[nodiscard]] std::vector<std::string> ListValueStrings() const;

    // For each declared method of the given class descriptor, returns the
    // full Dalvik method descriptor `Lcls;->name(proto)ret`. Empty if class
    // is not declared in any loaded dex.
    [[nodiscard]] std::vector<std::string>
    ListClassMethods(std::string_view class_descriptor) const;

    // The FORWARD direction of FindMethodsUsingStrings / FindClassesUsingStrings
    // ("which strings does THIS code load", vs "which code uses string S"), and the
    // code-scoped counterpart of the app-wide ListValueStrings.
    //
    // ListMethodStrings: the `const-string` / `const-string/jumbo` (0x1a/0x1b)
    // operands of ONE method's body, first-occurrence order, deduplicated. Raw
    // MUTF-8 (the caller decodes). Bytecode only — a `static final String` lives in
    // the class's EncodedValue array, not in any method body, so it is reported by
    // ListClassStrings instead. Empty for an external / abstract / native /
    // unresolved method (no body), mirroring RenderMethodSmali's "".
    [[nodiscard]] std::vector<std::string>
    ListMethodStrings(std::string_view method_descriptor);

    // ListClassStrings: the union of ListMethodStrings over the class's DECLARED
    // methods (ascending method_idx — the dex's per-class order, same as
    // ListClassMethods; no superclass walk), FOLLOWED BY this class's EncodedValue
    // static-field VALUE_STRING (0x17) initializers. Deduped, first-occurrence. Code
    // then static init mirrors ListValueStrings' (a)/(b) ordering. Empty if the class
    // is not declared in any loaded dex.
    [[nodiscard]] std::vector<std::string>
    ListClassStrings(std::string_view class_descriptor);

    // L1 — external reference enumeration. "External" means the descriptor's
    // class is not declared in any loaded dex. When framework_only is true,
    // results are further filtered to standard framework prefixes (android.*,
    // java.*, kotlin.*, ...) so user-extracted system code is excluded.
    [[nodiscard]] std::vector<ExternalTypeRef>
    ListExternalTypeRefs(bool framework_only = true) const;

    [[nodiscard]] std::vector<ExternalMethodRef>
    ListExternalMethodRefs(bool framework_only = true) const;

    [[nodiscard]] std::vector<ExternalFieldRef>
    ListExternalFieldRefs(bool framework_only = true) const;

    // L2 — return every call site that invokes the API described by
    // "Lpkg/Cls;->name(args)Ret;". Triggers a lazy warmup of upstream
    // caches (kMethodInvoking) on first call; subsequent calls are fast.
    [[nodiscard]] std::vector<CallSite>
    FindCallSitesToApi(std::string_view api_descriptor);

    // L2 (the FORWARD direction of FindCallSitesToApi) — every call site INSIDE the
    // given method, i.e. the methods it invokes (callees). Each CallSite fixes the
    // caller (the argument) and varies callee_descriptor. The method's body lives in
    // its declaring dex (LocateClassDex); returns empty for an external / bodyless /
    // unresolved method. Callee descriptors are resolved in the caller's dex.
    [[nodiscard]] std::vector<CallSite>
    FindCallSitesFromMethod(std::string_view method_descriptor);

    // L1.5 — produce a single-class summary suitable for Java-source-style
    // rendering. Works for both internal and external classes (see ClassSummary
    // docs). Returns a default-constructed ClassSummary with descriptor="" if
    // the class isn't referenced anywhere in the loaded APK.
    [[nodiscard]] ClassSummary GetClassSummary(std::string_view descriptor) const;

    // L7 — Find/Match wrappers over upstream's matcher engine. These build
    // FlatBuffer queries, invoke upstream FindClass/FindMethod/etc., and
    // convert the FlatBuffer results back to POD vectors for clean Python
    // binding. match_type: "equals" | "contains" | "starts_with" | "ends_with" | "regex".

    // Find classes whose name (Java-style or descriptor) matches a pattern.
    [[nodiscard]] std::vector<ClassRef>
    FindClassesByName(std::string_view name,
                      std::string_view match_type = "contains",
                      bool ignore_case = false);

    // Find classes whose bytecode uses the given strings.
    // If match_all is true (default) the class must contain ALL strings;
    // otherwise ANY match suffices.
    [[nodiscard]] std::vector<ClassRef>
    FindClassesUsingStrings(const std::vector<std::string>& strings,
                            std::string_view match_type = "contains",
                            bool ignore_case = false);

    // The DECLARATION-side counterpart of FindClassesUsingStrings (dexllm#20).
    // `using` searches the const-string bytecode index — "which code LOADS S" — so a
    // `static final String` the app declares but never loads is invisible to it (the
    // empty result is correct for that question; javac inlines a compile-time constant
    // at each use site, so a constant that IS used also exists as a const-string and
    // is found). This one searches the class-level EncodedValue VALUE_STRING (0x17)
    // initializers instead, answering "which class DECLARES S" — the only way to
    // locate an indicator that lives solely in a constant.
    //
    // Same match semantics as the whole find_* family (it reuses the core's
    // DexItem::IsStringMatched): match_type equals/contains/starts_with/ends_with/
    // regex (SimilarRegex ^prefix / suffix$), optional ignore_case, and ALL query
    // strings must match (each by some declared string of the class).
    // Matching compares raw MUTF-8 pool bytes; the binding encodes the caller's query
    // to MUTF-8 first (dexllm#19), so a supplementary-plane / NUL-bearing literal
    // matches like any other. A DIRECT C++ caller of this method must encode its own
    // query (dexkit::dad::mutf8::Utf8ToMutf8) — the conversion lives at the binding.
    // EDGE CASES diverge from the `using` family, deliberately: `using` routes an
    // empty-ish matcher through upstream's Aho-Corasick keyword path instead of
    // IsStringMatched, so an empty query list returns EVERY class there and nothing
    // here, and "" / "^" / "$" match 61 classes there vs every class that declares any
    // string here. For a non-empty pattern the two run the same comparison and agree.
    // There is deliberately no method-level analogue: a static-field EncodedValue
    // belongs to a class_def, not to a method (method annotations carry EncodedValues
    // too, but those are not what this index scans).
    [[nodiscard]] std::vector<ClassRef>
    FindClassesDeclaringStrings(const std::vector<std::string>& strings,
                                std::string_view match_type = "contains",
                                bool ignore_case = false);

    // Find methods whose body uses the given strings.
    [[nodiscard]] std::vector<MethodRef>
    FindMethodsUsingStrings(const std::vector<std::string>& strings,
                            std::string_view match_type = "contains",
                            bool ignore_case = false);

    // Batch class-by-strings query: {key → [strings]}. Returns {key → matches}.
    // Far faster than running N independent FindClassesUsingStrings calls
    // (upstream uses a shared Aho-Corasick trie internally).
    [[nodiscard]] std::map<std::string, std::vector<ClassRef>>
    BatchFindClassesUsingStrings(
        const std::map<std::string, std::vector<std::string>>& query_map,
        std::string_view match_type = "contains",
        bool ignore_case = false);

    // Batch method-by-strings query.
    [[nodiscard]] std::map<std::string, std::vector<MethodRef>>
    BatchFindMethodsUsingStrings(
        const std::map<std::string, std::vector<std::string>>& query_map,
        std::string_view match_type = "contains",
        bool ignore_case = false);

    // Find methods by name (optionally scoped to a declaring class).
    [[nodiscard]] std::vector<MethodRef>
    FindMethodsByName(std::string_view name,
                      std::string_view match_type = "contains",
                      std::string_view declaring_class = "",
                      bool ignore_case = false);

    // Find fields by name (optionally scoped to a declaring class). The field
    // arm of the L7 search family — `FieldRef` was declared for it in
    // api_ref.h and registered in the binding, but nothing produced one until
    // dexllm#37.
    [[nodiscard]] std::vector<FieldRef>
    FindFieldsByName(std::string_view name,
                     std::string_view match_type = "contains",
                     std::string_view declaring_class = "",
                     bool ignore_case = false);

    // Annotation-based search. annotation_class is matched against the
    // annotation's declared class descriptor (e.g. "Lkotlin/Metadata;").
    [[nodiscard]] std::vector<ClassRef>
    FindClassesByAnnotation(std::string_view annotation_class,
                            std::string_view match_type = "equals");

    [[nodiscard]] std::vector<MethodRef>
    FindMethodsByAnnotation(std::string_view annotation_class,
                            std::string_view match_type = "equals");

    // Structural class queries.
    [[nodiscard]] std::vector<ClassRef>
    FindClassesBySuperclass(std::string_view super_class_name,
                            std::string_view match_type = "equals");

    [[nodiscard]] std::vector<ClassRef>
    FindClassesImplementing(std::string_view interface_class_name,
                            std::string_view match_type = "equals");

    // Numeric literal matchers. The two flavors map to upstream's
    // EncodeValueInt and EncodeValueDouble (the most common cases).
    // Accepts arbitrary Python ints; values are masked to int32_t before
    // being put into EncodeValueInt (matches dex int storage semantics, so
    // 0xCAFEBABE passed from Python matches the same value in dex as
    // -889275714 in two's-complement).
    [[nodiscard]] std::vector<MethodRef>
    FindMethodsUsingIntLiterals(const std::vector<int64_t>& values);

    [[nodiscard]] std::vector<MethodRef>
    FindMethodsUsingDoubleLiterals(const std::vector<double>& values);

    // L4 — for every call site that invokes the given API, walk the caller's
    // bytecode and resolve each argument register to a ConstString / ConstInt /
    // ConstClass / Parameter / FieldRead / MethodReturn / Unknown origin via
    // basic-block-scoped forward register simulation. `depth` is how many
    // predecessor levels of basic blocks are searched above the call site's own
    // block (0 = that block alone); see dexkit::ext::AnalyzeInvokes.
    [[nodiscard]] std::vector<ResolvedCallSite>
    ResolveCallArgs(std::string_view api_descriptor,
                    uint32_t depth = dexkit::ext::kDefaultArgDepth);

    // L2.5 — field access-site xref. Every site that READS (iget*/sget*) or WRITES
    // (iput*/sput*) the given field: the core's field_get/put_method_ids reverse
    // index supplies the candidate accessors, and each one's body is then walked
    // for the per-INSTRUCTION offset + opcode — the same two-step shape
    // FindCallSitesToApi uses (reverse index -> EnumerateInvokeSites).
    // ``field_descriptor`` is the ``Lcls;->name:Type`` form; empty if the field is
    // not located in any loaded dex.
    //
    // dexllm#84: these returned bare method descriptors until v0.21, so the
    // per-instruction contract their own docs stated produced repeated IDENTICAL
    // strings. `{s.method_descriptor for s in ...}` is the old value, deduplicated.
    [[nodiscard]] std::vector<FieldAccessSite>
    FindFieldReadSites(std::string_view field_descriptor);
    [[nodiscard]] std::vector<FieldAccessSite>
    FindFieldWriteSites(std::string_view field_descriptor);

    // L2.5 — type-reference xref (signature positions): fields typed as the type +
    // methods that return it + methods that take it as a parameter. Scans every dex
    // (a type is referenced across dexes). ``type_descriptor`` is ``Lpkg/Cls;``.
    [[nodiscard]] TypeReferences
    FindTypeReferences(std::string_view type_descriptor);

    // L8 enumeration companions. Uniform scope axis: the bare form is all loaded
    // dexes; the ...InDex(dex_id) form is one dex (empty if dex_id out of range),
    // and the all-dexes form is exactly the concatenation over dexes.
    // Classes: DECLARED types (TypeDefFlags). Field/method descriptors: the dex's
    // id-table references (declared + referenced), so a cross-dex reference recurs
    // once per referencing dex.
    [[nodiscard]] std::vector<std::string> ListClassesInDex(int dex_id) const;
    [[nodiscard]] std::vector<std::string> ListFieldDescriptors() const;
    [[nodiscard]] std::vector<std::string> ListFieldDescriptorsInDex(int dex_id) const;
    [[nodiscard]] std::vector<std::string> ListMethodDescriptors() const;
    [[nodiscard]] std::vector<std::string> ListMethodDescriptorsInDex(int dex_id) const;
    // Raw bytes of one loaded dex image (empty if dex_id is out of range).
    [[nodiscard]] std::vector<uint8_t> GetDexBytes(int dex_id) const;
    // Provenance of one loaded dex — see DexOrigin. `dex_id == -1` (and empty
    // strings) when out of range.
    [[nodiscard]] DexOrigin GetDexOrigin(int dex_id) const;

    // L5 — baksmali-style text rendering. RenderMethod returns empty string
    // for unknown / native / abstract methods. RenderClass returns empty if
    // the class isn't declared in any loaded dex (external).
    [[nodiscard]] std::string
    RenderMethodSmali(std::string_view method_descriptor) const;

    [[nodiscard]] std::string
    RenderClassSmali(std::string_view class_descriptor) const;

    // Eager warm-up of upstream analysis caches needed for L2/L4. Optional;
    // FindCallSitesToApi calls this internally if not already warmed.
    void WarmAnalysisCaches();

    // Access to the underlying upstream DexKit (for advanced callers; binding
    // layer should prefer the typed methods above).
    dexkit::DexKit& core() { return *core_; }

private:
    // Verify + collect the structurally-valid dex(es) of ONE source onto the end
    // of `out`, recording per-dex verdicts in verify_status_ with the running
    // combined dex_id. Never throws for a verdict: a source that cannot be
    // opened, is not a container, or yields no dex is recorded as rows and its
    // one-line reason is written to `failure` (empty when it yielded a dex).
    // Returns how many logical dexes it accepted.
    size_t CollectInput(LoadInput& input, bool check_insns,
                        std::vector<std::unique_ptr<dexkit::MemMap>>& out,
                        std::string& failure);

    // Post-load invariant: the core parsed exactly the dexes we verified, and
    // every one of them produced a DexItem. Cheap, and it is what keeps the gate
    // honest — LogicalDexSlices mirrors the core's split rule, and a drift between
    // the two would silently reopen dexllm#25.
    void AssertLoadedDexesWereVerified(size_t accepted) const;

    // Lazily build api_resolve_index_ (one ApiResolveIndex per dex) for O(1) target
    // resolution in the caller reverse-index path. Idempotent (guarded by the flag).
    void EnsureApiResolveIndex();

    std::string apk_path_;
    std::vector<std::string> sources_;  // original construction sources
    LoadMode mode_ = LoadMode::Isolated;
    std::unique_ptr<dexkit::DexKit> core_;
    bool analysis_caches_warm_ = false;
    std::vector<ApiResolveIndex> api_resolve_index_;  // one per dex, empty until built
    bool api_resolve_index_built_ = false;

    // dexllm#20 — lazily built declaration index: per dex, one entry per class_def
    // that declares at least one static-field VALUE_STRING, holding its type_idx and
    // that class's declared string ids. Same lazy one-shot + GIL precondition as
    // EnsureApiResolveIndex (FindClassesDeclaringStrings does not release the GIL).
    struct DeclaredStrings {
        uint32_t type_idx;
        std::vector<uint32_t> string_ids;
    };
    void EnsureDeclaredStringIndex();
    // Retained-id budget. `static_values_off` may be SHARED by many class_defs (the
    // structural verifier only requires the array to parse), so a valid dex can point
    // every class_def at one huge encoded_array and make a retained index quadratic —
    // measured 5.7 MB dex -> 1.6 GB RSS. On exhaustion the index is refused and
    // queries scan per call instead (identical results, bounded memory). ~50x the
    // whole bundled corpus (38,865 declared strings summed over 22 APKs), so it only
    // bites on crafted input.
    static constexpr size_t kMaxDeclaredIds = 1u << 21;
    std::vector<std::vector<DeclaredStrings>> declared_string_index_;
    bool declared_string_index_built_ = false;
    bool declared_string_index_disabled_ = false;
    std::unique_ptr<DexItemCodeSource> code_source_;  // lazy-constructed
    std::vector<DexVerifyStatus> verify_status_;      // load-boundary verdicts
    // One probe per construction source, in GetSources() order, recorded by
    // CollectInput — which already runs ProbeContainer to decide HOW to load,
    // so this keeps a result that was being computed and thrown away.
    std::vector<ContainerInfo> source_info_;
    int next_dex_id_ = 0;  // running dex_id handed out to accepted LOGICAL dexes
    // Provenance of one loaded image, recorded by CollectInput BEFORE the image
    // is moved into the core. Keyed by image rather than by dex_id because the
    // core splits a concatenated image into several logical dexes, so the
    // dex_id -> source relation is only knowable after the load; DexItem keeps the
    // image alive for the session, so these pointers stay valid.
    struct ImageOrigin {
        std::string source;
        std::string entry;
        // Where this image started in the container it was read from. 0 unless
        // the image is a salvaged copy of one slice of a concatenated source, in
        // which case adding it keeps DexOrigin::offset the same value an
        // all-verified load of that container would have reported.
        uint32_t base_offset = 0;
    };
    std::unordered_map<const dexkit::MemMap*, ImageOrigin> image_origin_;
};

// Public for testing/customisation: returns true if the descriptor is a
// standard Android/Java framework type (Landroid/, Ljava/, Lkotlin/, ...).
[[nodiscard]] bool IsFrameworkDescriptor(std::string_view descriptor);

}  // namespace dexkit::ext
