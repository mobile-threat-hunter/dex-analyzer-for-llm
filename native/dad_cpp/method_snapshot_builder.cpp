// method_snapshot_builder.cpp — turns DexItem (via IDexCodeSource) into an
// immutable MethodSnapshot for DAD consumption.
//
// Pipeline (single-pass per method):
//   1. Resolve metadata (cls/name/proto/access/lparams).
//   2. Walk insns[] linearly, decoding each instruction:
//        - skip payload sequences (0x0100/0x0200/0x0300 markers)
//        - resolve const-pool ref (string/type/method/field) per opcode
//        - pre-compute branch_target (byte-absolute) for branch ops
//   3. Locate fill-array-data / switch payloads (via signed offset field).
//   4. Compute basic-block leaders + split into RawBlocks (pointer-stable).
//   5. Compute CFG successor edges (Fallthrough / Branch / SwitchCase / ...).
//   6. Parse try/catch tables, attach handlers per block AND aggregate
//      method-level.
//
// All byte-offset conventions documented in method_snapshot.h.

#include "method_snapshot.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>

#include "dex_code_source.h"
#include "slicer/dex_bytecode.h"
#include "slicer/dex_format.h"
#include "util.h"  // GetAccessMethod, GetTypeSize, GetParamsType

namespace dexkit::dad {

namespace {

// ─── small helpers ────────────────────────────────────────────────────────

inline size_t Align4(size_t off) { return (off + 3) & ~size_t{3}; }

inline std::string FormatBlockName(uint32_t byte_off) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "B@0x%04X", byte_off);
    return std::string(buf);
}

// uleb128 decoder — advances `p`, never reads at or past `end` (malformed-dex
// safe: a missing terminator stops at `end` rather than running off the buffer).
uint32_t ReadUleb128(const uint8_t*& p, const uint8_t* end) {
    uint32_t result = 0;
    int shift = 0;
    while (p < end) {
        uint8_t b = *p++;
        result |= static_cast<uint32_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
        if (shift >= 35) break;  // overlong guard
    }
    return result;
}

// sleb128 decoder — advances `p`, bounded by `end`.
int32_t ReadSleb128(const uint8_t*& p, const uint8_t* end) {
    int32_t result = 0;
    int shift = 0;
    uint8_t b = 0;
    while (p < end) {
        b = *p++;
        result |= static_cast<int32_t>(b & 0x7F) << shift;
        shift += 7;
        if ((b & 0x80) == 0) break;
        if (shift >= 35) break;  // overlong guard
    }
    if (shift < 32 && (b & 0x40)) {
        result |= -(int32_t{1} << shift);  // sign-extend
    }
    return result;
}

// Branch offset (code-units) for branch opcodes. Returns 0 for non-branches.
int32_t ExtractBranchOffsetCodeUnits(const dex::Instruction& ins,
                                     dex::Opcode op) {
    switch (dex::GetFormatFromOpcode(op)) {
        case dex::k10t: return static_cast<int32_t>(static_cast<int8_t>(ins.vA));
        case dex::k20t: return static_cast<int32_t>(static_cast<int16_t>(ins.vA));
        case dex::k21t: return static_cast<int32_t>(static_cast<int16_t>(ins.vB));
        case dex::k22t: return static_cast<int32_t>(static_cast<int16_t>(ins.vC));
        case dex::k30t: return static_cast<int32_t>(ins.vA);
        case dex::k31t: return static_cast<int32_t>(ins.vB);
        default: return 0;
    }
}

bool IsBranchOpcode(dex::Opcode op) {
    // goto, goto/16, goto/32, if-*, packed-switch, sparse-switch
    // Also fill-array-data — same k31t format with a 32-bit signed offset to
    // its payload. The offset itself is a data ref (not control flow), but
    // the offset-extraction + owner_to_payload wiring is shared with switches.
    return (op >= dex::OP_GOTO && op <= dex::OP_GOTO_32)
        || (op >= dex::OP_IF_EQ && op <= dex::OP_IF_LEZ)
        || op == dex::OP_PACKED_SWITCH || op == dex::OP_SPARSE_SWITCH
        || op == dex::OP_FILL_ARRAY_DATA;
}

bool IsConditionalBranch(dex::Opcode op) {
    return op >= dex::OP_IF_EQ && op <= dex::OP_IF_LEZ;
}

bool IsUnconditionalBranch(dex::Opcode op) {
    return op >= dex::OP_GOTO && op <= dex::OP_GOTO_32;
}

bool IsSwitch(dex::Opcode op) {
    return op == dex::OP_PACKED_SWITCH || op == dex::OP_SPARSE_SWITCH;
}

bool IsReturn(dex::Opcode op) {
    return op >= dex::OP_RETURN_VOID && op <= dex::OP_RETURN_OBJECT;
}

bool IsThrow(dex::Opcode op) { return op == dex::OP_THROW; }

// True if instruction terminates the block (no fall-through).
bool IsBlockTerminator(dex::Opcode op) {
    return IsReturn(op) || IsThrow(op) || IsUnconditionalBranch(op);
}

// Detect payload "instruction" markers (first code-unit value).
//   0x0100 = packed-switch-payload, 0x0200 = sparse, 0x0300 = fill-array-data.
bool IsPayloadMarker(dex::u2 first_unit) {
    return first_unit == 0x0100 || first_unit == 0x0200 || first_unit == 0x0300;
}

// Code units dex::GetWidthFromBytecode reads to compute a width: it dereferences
// the payload size field (packed/sparse read p[1] = 2 units; fill-array reads
// p[1..3] = 4 units); a regular opcode reads only p[0].
size_t PayloadHeaderUnits(dex::u2 first_unit) {
    if (first_unit == 0x0100 || first_unit == 0x0200) return 2;
    if (first_unit == 0x0300) return 4;
    return 1;
}

// Bounds-checked instruction width. Guards the size-field read GetWidthFromBytecode
// performs (which OOB-reads on a payload marker near the buffer end), then
// validates the full instruction fits. Throws on malformed/truncated input —
// the per-method try/catch turns that into an empty decompile, not a crash.
size_t SafeWidth(const dex::u2* p, const dex::u2* end) {
    if (p >= end || p + PayloadHeaderUnits(*p) > end) {
        throw std::runtime_error(
            "malformed dex: truncated instruction/payload header");
    }
    size_t w = dex::GetWidthFromBytecode(p);
    if (w == 0 || p + w > end) {
        throw std::runtime_error("malformed dex: instruction extends past insns");
    }
    return w;
}

// ─── const-pool resolution ────────────────────────────────────────────────

ConstRef ResolveConstRef(const dex::Instruction& decoded, dex::Opcode op,
                         IDexCodeSource& src, uint16_t dex_id) {
    dex::InstructionIndexType idx_type = dex::GetIndexTypeFromOpcode(op);
    // Index lives in vB for most formats, but for k22c (iget/iput/instance-of
    // /new-array) the index is in vC (vB is a second register). Choose
    // based on instruction format.
    dex::InstructionFormat fmt = dex::GetFormatFromOpcode(op);
    auto pick_idx = [&]() -> uint32_t {
        if (fmt == dex::k22c || fmt == dex::k22cs) return decoded.vC;
        return decoded.vB;
    };
    switch (idx_type) {
        case dex::kIndexStringRef: {
            uint32_t i = pick_idx();
            return StringConst{src.GetString(dex_id, i), i};
        }
        case dex::kIndexTypeRef: {
            uint32_t i = pick_idx();
            return TypeConst{src.GetTypeName(dex_id, i), i};
        }
        case dex::kIndexMethodRef: {
            uint32_t i = pick_idx();
            return MethodConst{src.GetMethodRefTriple(dex_id, i), i, {}};
        }
        case dex::kIndexMethodAndProtoRef: {
            // dexllm#60: invoke-polymorphic carries TWO indices — meth@BBBB in vB
            // and proto@HHHH in arg[4] (both k45cc and k4rcc; see slicer's
            // DecodeInstruction). The method identifies what is called, the proto
            // says with what.
            uint32_t i = decoded.vB;
            return MethodConst{src.GetMethodRefTriple(dex_id, i), i,
                               src.GetProto(dex_id, decoded.arg[4])};
        }
        case dex::kIndexFieldRef: {
            uint32_t i = pick_idx();
            return FieldConst{src.GetFieldRefTriple(dex_id, i), i};
        }
        case dex::kIndexCallSiteRef: {
            // dexllm#67: invoke-custom (0xFC/0xFD). The operand names a
            // `call_site_ids` entry, not a method, so there is no triple to
            // resolve — the source reads the bootstrap, the target name and the
            // call type out of the entry's encoded_array. An unresolved entry
            // still yields a CallSiteConst (with `ok == false`), so the dispatch
            // arm can tell "this is an invoke-custom we could not read" from
            // "this opcode carries no const-pool reference at all".
            uint32_t i = decoded.vB;
            return CallSiteConst{src.GetCallSite(dex_id, i), i};
        }
        default:
            return std::monostate{};
    }
}

// ─── payload extraction ───────────────────────────────────────────────────

// Payloads live inside `insns[]`; `end` = insns + insns_size. The declared
// element count comes straight from (possibly malformed) dex bytes, so each
// parser clamps it to what actually fits before reading the tail — preventing
// an out-of-bounds read on a crafted payload near the end of the code item.
// A payload's declared element count comes straight from dex bytes. On VALID
// input VerifyInsns + GetWidthFromBytecode bound it (so the clamp below is a
// no-op), but VerifyInsns only checks a switch/fill-array branch TARGET is
// in-range — NOT that the bytes there are a correctly-sized payload. A crafted
// target can point at a fabricated marker with a huge `size`, so each parser
// MUST clamp the size-driven read to what fits before `end` to avoid an OOB read.
PayloadVariant ParsePackedSwitchPayload(const dex::u2* p, const dex::u2* end) {
    PayloadPackedSwitch ps;
    // layout: u2 ident=0x0100, u2 size, s4 first_key, s4 targets[size]
    if (p + 4 > end) return std::monostate{};
    uint16_t size = p[1];
    ps.first_key = *reinterpret_cast<const int32_t*>(p + 2);
    const int32_t* tgts = reinterpret_cast<const int32_t*>(p + 4);
    const size_t avail = static_cast<size_t>(end - (p + 4)) / 2;  // u2 units → s4
    const size_t n = std::min(static_cast<size_t>(size), avail);
    ps.targets.assign(tgts, tgts + n);
    return ps;
}

PayloadVariant ParseSparseSwitchPayload(const dex::u2* p, const dex::u2* end) {
    PayloadSparseSwitch ss;
    // layout: u2 ident=0x0200, u2 size, s4 keys[size], s4 targets[size]
    if (p + 4 > end) return std::monostate{};
    uint16_t size = p[1];
    const int32_t* keys = reinterpret_cast<const int32_t*>(p + 2);
    // keys[size] + targets[size] = 2*size s4 words after p+2.
    const size_t avail = static_cast<size_t>(end - (p + 2)) / 2;  // u2 units → s4
    const size_t n = std::min(static_cast<size_t>(size), avail / 2);
    const int32_t* tgts = keys + n;
    ss.keys.assign(keys, keys + n);
    ss.targets.assign(tgts, tgts + n);
    return ss;
}

PayloadVariant ParseFillArrayPayload(const dex::u2* p, const dex::u2* end) {
    PayloadFillArray pa;
    // layout: u2 ident=0x0300, u2 element_width, u4 size, u1 data[size*ew]
    if (p + 4 > end) return std::monostate{};
    pa.element_width = p[1];
    pa.size = *reinterpret_cast<const uint32_t*>(p + 2);
    const uint8_t* data = reinterpret_cast<const uint8_t*>(p + 4);
    const size_t avail_bytes = static_cast<size_t>(end - (p + 4)) * 2;  // u2 → bytes
    size_t total = static_cast<size_t>(pa.element_width) * pa.size;
    if (total > avail_bytes) total = avail_bytes;
    pa.data.assign(data, data + total);
    return pa;
}

PayloadVariant ParsePayloadAt(const dex::u2* p, const dex::u2* end) {
    if (p + 1 > end) return std::monostate{};
    switch (p[0]) {
        case 0x0100: return ParsePackedSwitchPayload(p, end);
        case 0x0200: return ParseSparseSwitchPayload(p, end);
        case 0x0300: return ParseFillArrayPayload(p, end);
        default: return std::monostate{};
    }
}

// ─── leader computation ───────────────────────────────────────────────────

struct DecodePass {
    std::vector<RawIns> ins;                  // pointer-stable after reserve
    std::set<uint32_t> leader_byte_offs;      // sorted leader byte offsets
    // payload_byte_off → owning instruction's byte_off (for back-mapping)
    std::unordered_map<uint32_t, uint32_t> payload_to_owner;
    // owner ins byte_off → payload byte_off
    std::unordered_map<uint32_t, uint32_t> owner_to_payload;
    uint32_t insns_byte_size = 0;
};

DecodePass DecodeAllInsns(const dex::Code* code, IDexCodeSource& src,
                          uint16_t dex_id) {
    DecodePass pass;

    // PRECONDITION: this dex passed dexkit::ext::VerifyDex at load (see
    // native/core_ext/dex_verifier.h), so VerifyCodeItem's CheckListSize already
    // proved code->insns_size fits within the dex image — base+insns_units never
    // exceeds the mmap. The instruction-span clamp that used to re-defend a
    // corrupt insns_size here was removed as redundant with the verifier.
    const dex::u2* base = code->insns;
    size_t insns_units = code->insns_size;
    const dex::u2* end_p = base + insns_units;
    pass.insns_byte_size = static_cast<uint32_t>(insns_units * 2);

    // First pass: count real instructions (skip payloads) to reserve storage.
    {
        const dex::u2* p = base;
        size_t cnt = 0;
        while (p < end_p) {
            size_t w = SafeWidth(p, end_p);
            if (!IsPayloadMarker(*p)) ++cnt;
            p += w;
        }
        pass.ins.reserve(cnt);
    }

    // Second pass: build RawIns (skipping payloads).
    const dex::u2* p = base;
    while (p < end_p) {
        size_t w = SafeWidth(p, end_p);
        uint32_t byte_off = static_cast<uint32_t>((p - base) * 2);
        if (IsPayloadMarker(*p)) {
            p += w;
            continue;
        }
        RawIns ri;
        ri.byte_off = byte_off;
        ri.length_bytes = static_cast<uint16_t>(w * 2);
        ri.decoded = dex::DecodeInstruction(p);
        ri.opcode = ri.decoded.opcode;
        ri.const_ref = ResolveConstRef(ri.decoded, ri.opcode, src, dex_id);

        // Branch target pre-computation.
        if (IsBranchOpcode(ri.opcode)) {
            int32_t off_cu = ExtractBranchOffsetCodeUnits(ri.decoded, ri.opcode);
            // Target in-range by construction: VerifyInsns validated every branch
            // /switch/array-data target lands inside insns[] at load (the bounds
            // throw that used to live here was removed as redundant).
            int64_t target = static_cast<int64_t>(ri.byte_off)
                           + static_cast<int64_t>(off_cu) * 2;
            // For switches and fill-array, target is the PAYLOAD location.
            if (IsSwitch(ri.opcode) || ri.opcode == dex::OP_FILL_ARRAY_DATA) {
                pass.payload_to_owner[static_cast<uint32_t>(target)] = ri.byte_off;
                pass.owner_to_payload[ri.byte_off] = static_cast<uint32_t>(target);
                // branch_target NOT used for the loader itself (it's a data ref)
            } else {
                ri.branch_target = static_cast<uint32_t>(target);
            }
        }
        pass.ins.push_back(ri);
        p += w;
    }

    return pass;
}

// Compute basic-block leader set.
//   - first instruction
//   - branch targets (if-*, goto)
//   - instruction immediately after a branch/return/throw
//   - switch case targets (need payload parse)
//   - exception handler entries (added later in BuildExceptions)
void ComputeLeaders(DecodePass& pass, const dex::Code* code) {
    if (pass.ins.empty()) return;
    pass.leader_byte_offs.insert(pass.ins.front().byte_off);

    for (size_t i = 0; i < pass.ins.size(); ++i) {
        const RawIns& ri = pass.ins[i];
        // Successor of block-terminator → leader
        if (i + 1 < pass.ins.size() && IsBlockTerminator(ri.opcode)) {
            pass.leader_byte_offs.insert(pass.ins[i + 1].byte_off);
        }
        // Conditional branch → next ins is leader (false branch)
        if (i + 1 < pass.ins.size() && IsConditionalBranch(ri.opcode)) {
            pass.leader_byte_offs.insert(pass.ins[i + 1].byte_off);
        }
        // Packed/sparse-switch → next ins is leader (default fall-through).
        // Without this the switch and the following instruction stay in the
        // same basic block, so BuildNodeFromBlock sees the post-switch op
        // as last_op and never picks the SwitchBlock subclass.
        if (i + 1 < pass.ins.size() && IsSwitch(ri.opcode)) {
            pass.leader_byte_offs.insert(pass.ins[i + 1].byte_off);
        }
        // Branch target → leader (if/goto only; switch/fill-array targets are
        // handled via payload parse below)
        if (ri.branch_target != UINT32_MAX) {
            pass.leader_byte_offs.insert(ri.branch_target);
        }
        // Switch / fill-array: parse payload to find case targets.
        auto it = pass.owner_to_payload.find(ri.byte_off);
        if (it != pass.owner_to_payload.end()) {
            uint32_t payload_byte_off = it->second;
            if (payload_byte_off + 4 > pass.insns_byte_size) continue;
            const dex::u2* pp = code->insns + (payload_byte_off / 2);
            PayloadVariant pv = ParsePayloadAt(pp, code->insns + code->insns_size);
            if (auto* ps = std::get_if<PayloadPackedSwitch>(&pv)) {
                for (int32_t off_cu : ps->targets) {
                    int64_t t = static_cast<int64_t>(ri.byte_off)
                              + static_cast<int64_t>(off_cu) * 2;
                    if (t >= 0 && t < pass.insns_byte_size)
                        pass.leader_byte_offs.insert(static_cast<uint32_t>(t));
                }
            } else if (auto* ss = std::get_if<PayloadSparseSwitch>(&pv)) {
                for (int32_t off_cu : ss->targets) {
                    int64_t t = static_cast<int64_t>(ri.byte_off)
                              + static_cast<int64_t>(off_cu) * 2;
                    if (t >= 0 && t < pass.insns_byte_size)
                        pass.leader_byte_offs.insert(static_cast<uint32_t>(t));
                }
            }
        }
    }
}

// ─── exception table parsing ──────────────────────────────────────────────

struct ParsedHandler {
    std::string_view type;     // empty for catch-all
    uint32_t handler_byte_off;
    uint32_t block_id = UINT32_MAX;  // set by SplitSharedHandlers only
};
struct ParsedTry {
    uint32_t start_byte;
    uint32_t end_byte;          // exclusive
    std::vector<ParsedHandler> handlers;
};

// The first clause that matches is the only one that runs, so one listed after
// a clause of its own type, or after `Throwable`, never does -- d8 writes both
// for a nested try-with-resources. DAD keeps it; javac rejects it.
void DropDeadClauses(std::vector<ParsedHandler>& handlers) {
    std::vector<ParsedHandler> live;
    for (const ParsedHandler& h : handlers) {
        const bool dead = std::any_of(live.begin(), live.end(), [&](const auto& l) {
            return l.type == h.type || l.type.empty() || l.type == "Ljava/lang/Throwable;";
        });
        if (!dead) live.push_back(h);
    }
    handlers = std::move(live);
}

std::vector<ParsedTry> ParseExceptions(const dex::Code* code,
                                       IDexCodeSource& src,
                                       uint16_t dex_id,
                                       const uint8_t* img_end) {
    std::vector<ParsedTry> result;
    if (code->tries_size == 0) return result;

    const dex::u2* after_insns = code->insns + code->insns_size;
    size_t aligned = Align4(reinterpret_cast<size_t>(after_insns));
    const dex::TryBlock* tries =
        reinterpret_cast<const dex::TryBlock*>(aligned);
    const uint8_t* handlers_base =
        reinterpret_cast<const uint8_t*>(tries + code->tries_size);

    // The tries[] array and handler list live after insns in the dex image.
    // `end` bounds every raw read against the mmap'd image so a crafted
    // tries_size / handler_off / leb128 can't run off the buffer. When the
    // source can't report image bounds (default impl), fall back to a small
    // local cap — handler lists are tiny.
    const uint8_t* end = img_end ? img_end : handlers_base + (1u << 16);
    if (reinterpret_cast<const uint8_t*>(tries + code->tries_size) > end) {
        return result;  // tries array itself overflows the image — malformed
    }

    // handlers_size is uleb128 at handlers_base; advances pointer
    const uint8_t* hp = handlers_base;
    ReadUleb128(hp, end);  // handlers_size (used only as a sanity hint)

    for (uint16_t i = 0; i < code->tries_size; ++i) {
        const dex::TryBlock& tb = tries[i];
        ParsedTry pt;
        pt.start_byte = tb.start_addr * 2;
        pt.end_byte = (tb.start_addr + tb.insn_count) * 2;

        const uint8_t* p = handlers_base + tb.handler_off;
        if (p < handlers_base || p >= end) continue;  // bad handler_off
        // Re-read handlers_size? No — handler_off is from handlers_base.
        // Actually per DEX spec, handler_off is offset from start of
        // encoded_catch_handler_list (which begins with uleb128 size, then
        // raw handlers). Conventionally tools compute it relative to the
        // start of the list including the size prefix. Slicer behaves
        // identically. handler_off here points to the start of an
        // encoded_catch_handler.

        int32_t size = ReadSleb128(p, end);
        bool has_catch_all = (size <= 0);
        // abs in 64-bit: std::abs(INT32_MIN) is UB (no positive int32). The
        // verifier bounds handler size to [-65536, 65536] so this can't reach
        // INT32_MIN on validated input, but the wider cast removes the latent UB.
        int64_t typed_count = std::abs(static_cast<int64_t>(size));

        for (int64_t j = 0; j < typed_count && p < end; ++j) {
            uint32_t type_idx = ReadUleb128(p, end);
            uint32_t handler_addr_cu = ReadUleb128(p, end);
            ParsedHandler ph;
            ph.type = src.GetTypeName(dex_id, type_idx);
            ph.handler_byte_off = handler_addr_cu * 2;
            pt.handlers.push_back(ph);
        }
        if (has_catch_all) {
            uint32_t handler_addr_cu = ReadUleb128(p, end);
            ParsedHandler ph;
            ph.type = {};  // empty = catch-all
            ph.handler_byte_off = handler_addr_cu * 2;
            pt.handlers.push_back(ph);
        }
        DropDeadClauses(pt.handlers);
        result.push_back(std::move(pt));
    }
    return result;
}

// ─── block splitting ──────────────────────────────────────────────────────

// A try range covers whole blocks (AttachExceptionHandlers looks at a block's
// start), so a block must not run past the range into code that can throw: that
// code would join the `try`. DAD splits at a range's start only. What cannot
// throw stays, a move-result with its invoke among it; so does a monitor-exit,
// which neither emitter writes.
void AddTryEndLeaders(DecodePass& pass, const std::vector<ParsedTry>& tries) {
    for (const auto& pt : tries) {
        auto it = std::lower_bound(
            pass.ins.begin(), pass.ins.end(), pt.end_byte,
            [](const RawIns& ri, uint32_t off) { return ri.byte_off < off; });
        for (; it != pass.ins.end() && !pass.leader_byte_offs.count(it->byte_off); ++it)
            if (it->opcode != dex::OP_MONITOR_EXIT &&
                dex::GetFlagsFromOpcode(it->opcode) & dex::kThrow) {
                pass.leader_byte_offs.insert(it->byte_off);
                break;
            }
    }
}

// Compute block_id for a given byte_off; returns UINT32_MAX if not a leader.
uint32_t FindBlockIdForByteOff(const std::vector<RawBlock>& blocks,
                               uint32_t byte_off) {
    for (uint32_t i = 0; i < blocks.size(); ++i) {
        if (blocks[i].start_byte == byte_off) return i;
    }
    return UINT32_MAX;
}

// Given a sorted leader set + ins_storage, partition into RawBlocks.
// MUST be called AFTER ins_storage is finalized (vector won't grow).
void SplitIntoBlocks(MethodSnapshot& snap, const DecodePass& pass) {
    std::vector<uint32_t> leaders(pass.leader_byte_offs.begin(),
                                  pass.leader_byte_offs.end());

    // Map byte_off → ins index (for span construction).
    std::vector<size_t> ins_idx_by_byte;
    if (!snap.ins_storage.empty()) {
        uint32_t max_off = snap.ins_storage.back().byte_off
                         + snap.ins_storage.back().length_bytes;
        ins_idx_by_byte.assign(max_off, SIZE_MAX);
        for (size_t i = 0; i < snap.ins_storage.size(); ++i) {
            ins_idx_by_byte[snap.ins_storage[i].byte_off] = i;
        }
    }

    snap.blocks.reserve(leaders.size());
    for (size_t li = 0; li < leaders.size(); ++li) {
        uint32_t start = leaders[li];
        uint32_t end = (li + 1 < leaders.size()) ? leaders[li + 1]
                                                  : pass.insns_byte_size;

        RawBlock blk;
        blk.start_byte = start;
        blk.end_byte = end;
        blk.name = FormatBlockName(start);

        // Locate ins range in ins_storage.
        size_t first_idx = (start < ins_idx_by_byte.size())
                             ? ins_idx_by_byte[start] : SIZE_MAX;
        if (first_idx == SIZE_MAX) {
            // `start` is not the offset of a decoded instruction (dexllm#77).
            // A leader only has to be an in-range BYTE OFFSET — `VerifyInsns`
            // bounds a branch/switch target and a try-range start without
            // requiring an instruction boundary, and ART's structural verifier
            // does not either — so it may point INTO a payload (which
            // DecodeAllInsns skips) or into the TAIL of a multi-unit
            // instruction. Looking the span up at the START ALONE then yielded
            // an empty block EVEN WHEN instructions lie inside [start, end),
            // and those instructions belonged to no block at all: the body was
            // SILENTLY DROPPED while `render_method_smali` still listed it, the
            // two views of one method disagreeing with the Java one wrong.
            // So take the first instruction AT OR AFTER `start` that is still
            // inside the span. `ins_storage` is filled by a linear decode, so
            // it is sorted by `byte_off` and a binary search is exact.
            //
            // UNREACHED on a well-formed dex: every leader is either
            // `pass.ins[i].byte_off` (the fall-through / terminator-successor
            // rules) or a target a compiler emitted at a boundary, so the
            // lookup above hits and this branch is skipped. That is what makes
            // the corpus a/b byte-identical rather than merely measured so.
            auto it = std::lower_bound(
                snap.ins_storage.begin(), snap.ins_storage.end(), start,
                [](const RawIns& ri, uint32_t off) {
                    return ri.byte_off < off;
                });
            if (it != snap.ins_storage.end() && it->byte_off < end) {
                first_idx = static_cast<size_t>(it - snap.ins_storage.begin());
            }
            // Recorded whether or not the scan found one, and PER BLOCK:
            // which blocks are ever REACHED is decided by Construct's bfs, and
            // a block in dead code must not make the method claim a
            // reinterpretation that never happened.
            //
            // The `ins_storage` condition is OBSERVABLY REDUNDANT and is kept
            // for the field's own meaning: with no decodable instruction
            // `ins_idx_by_byte` is empty so EVERY start misses, and a try-range
            // leader alone makes `blocks` non-empty (dexllm#73) — but no graph
            // is built for such a method, so the marker cannot fire either way
            // and a mutant dropping this condition is a PROVEN EQUIVALENT.
            // What it buys is that `starts_off_instruction` is not VACUOUSLY
            // true on every block of a method with no instruction to be off the
            // boundary of.
            if (!snap.ins_storage.empty()) {
                blk.starts_off_instruction = true;
            }
        }
        size_t last_idx = first_idx;
        // Find last instruction with byte_off < end
        if (first_idx != SIZE_MAX) {
            for (size_t i = first_idx;
                 i < snap.ins_storage.size()
                   && snap.ins_storage[i].byte_off < end;
                 ++i) {
                last_idx = i;
            }
            blk.ins = std::span<const RawIns>(
                snap.ins_storage.data() + first_idx,
                last_idx - first_idx + 1);
            blk.last_length_bytes = snap.ins_storage[last_idx].length_bytes;
        }
        snap.blocks.push_back(std::move(blk));
    }
}

void ComputeChildEdges(MethodSnapshot& snap, const DecodePass& pass,
                       const dex::Code* code,
                       const std::set<uint32_t>& handler_offs) {
    for (RawBlock& blk : snap.blocks) {
        if (blk.ins.empty()) {
            // The block's WHOLE span is non-instruction bytes — payload data,
            // or the tail of an instruction that starts before it. (A span that
            // merely BEGINS off a boundary keeps its instructions: see the
            // forward scan in SplitIntoBlocks.) Skipping such a block outright
            // left it with no successor, so everything after it became
            // unreachable and the body was silently dropped. Control that
            // reaches these bytes continues at the next instruction, so the
            // block falls through. The method is already marked by
            // `control_enters_non_instruction`, which SplitIntoBlocks set when
            // it saw the same start miss.
            uint32_t nxt = (blk.end_byte > blk.start_byte
                            && !handler_offs.count(blk.start_byte))
                             ? FindBlockIdForByteOff(snap.blocks, blk.end_byte)
                             : UINT32_MAX;
            if (nxt != UINT32_MAX) {
                blk.childs.push_back({ChildEdge::Kind::Fallthrough, nxt});
            }
            continue;
        }
        const RawIns& last = blk.ins.back();

        if (IsReturn(last.opcode) || IsThrow(last.opcode)) {
            // No successors.
            continue;
        }

        if (IsUnconditionalBranch(last.opcode)) {
            uint32_t tgt_id = FindBlockIdForByteOff(snap.blocks,
                                                    last.branch_target);
            if (tgt_id != UINT32_MAX) {
                blk.childs.push_back({ChildEdge::Kind::Branch, tgt_id});
            }
            continue;
        }

        if (IsConditionalBranch(last.opcode)) {
            uint32_t true_id = FindBlockIdForByteOff(snap.blocks,
                                                     last.branch_target);
            uint32_t false_id = FindBlockIdForByteOff(snap.blocks,
                                                      blk.end_byte);
            // Child ORDER must match androguard's, because DAD consumes
            // node.childs order for bfs() construction (→ shared-vmap set_type
            // winner / tmp numbering) AND for graph.sucs() (→ compute_rpo
            // post-order → ins numbering). androguard's `determineNext` for the
            // `if` opcodes (0x32-0x3D) returns `[fall-through, branch-target]`
            // (core/dex/__init__.py: `[cur_idx + length, off + cur_idx]`), so
            // the FALSE (fall-through) edge is listed before the TRUE (branch)
            // edge. Emitting them branch-first reversed the bfs traversal of a
            // diamond's two arms, landing reused registers on the wrong
            // unified type vs DAD (e.g. `catch (Heastindian)` where DAD gives
            // `catch (Nevanescent)`). Kind tags drive true_branch/false_branch
            // wiring in Construct, so order is free to match androguard here.
            if (false_id != UINT32_MAX)
                blk.childs.push_back({ChildEdge::Kind::BranchFalse, false_id});
            if (true_id != UINT32_MAX)
                blk.childs.push_back({ChildEdge::Kind::Branch, true_id});
            continue;
        }

        if (IsSwitch(last.opcode)) {
            // Default = fall-through (next byte)
            uint32_t default_id = FindBlockIdForByteOff(snap.blocks,
                                                       blk.end_byte);
            if (default_id != UINT32_MAX)
                blk.childs.push_back({ChildEdge::Kind::SwitchDefault, default_id});
            // Cases from payload
            auto it = pass.owner_to_payload.find(last.byte_off);
            if (it != pass.owner_to_payload.end()) {
                uint32_t payload_byte_off = it->second;
                const dex::u2* pp = code->insns + (payload_byte_off / 2);
                PayloadVariant pv = ParsePayloadAt(pp, code->insns + code->insns_size);
                if (auto* ps = std::get_if<PayloadPackedSwitch>(&pv)) {
                    for (size_t k = 0; k < ps->targets.size(); ++k) {
                        int64_t t = static_cast<int64_t>(last.byte_off)
                                  + static_cast<int64_t>(ps->targets[k]) * 2;
                        uint32_t case_id = FindBlockIdForByteOff(snap.blocks,
                            static_cast<uint32_t>(t));
                        if (case_id != UINT32_MAX) {
                            blk.childs.push_back({
                                ChildEdge::Kind::SwitchCase, case_id,
                                ps->first_key + static_cast<int32_t>(k)});
                        }
                    }
                    blk.payloads[last.byte_off] = std::move(pv);
                } else if (auto* ss = std::get_if<PayloadSparseSwitch>(&pv)) {
                    for (size_t k = 0; k < ss->targets.size(); ++k) {
                        int64_t t = static_cast<int64_t>(last.byte_off)
                                  + static_cast<int64_t>(ss->targets[k]) * 2;
                        uint32_t case_id = FindBlockIdForByteOff(snap.blocks,
                            static_cast<uint32_t>(t));
                        if (case_id != UINT32_MAX) {
                            blk.childs.push_back({
                                ChildEdge::Kind::SwitchCase, case_id,
                                ss->keys[k]});
                        }
                    }
                    blk.payloads[last.byte_off] = std::move(pv);
                }
            }
            continue;
        }

        // Default: fall-through
        uint32_t fall_id = FindBlockIdForByteOff(snap.blocks, blk.end_byte);
        if (fall_id != UINT32_MAX) {
            blk.childs.push_back({ChildEdge::Kind::Fallthrough, fall_id});
        }
    }

    // Also resolve fill-array-data payloads (not branches, but need attaching)
    for (RawBlock& blk : snap.blocks) {
        for (const RawIns& ri : blk.ins) {
            if (ri.opcode != dex::OP_FILL_ARRAY_DATA) continue;
            auto it = pass.owner_to_payload.find(ri.byte_off);
            if (it == pass.owner_to_payload.end()) continue;
            uint32_t payload_byte_off = it->second;
            const dex::u2* pp = code->insns + (payload_byte_off / 2);
            blk.payloads[ri.byte_off] = ParsePayloadAt(pp, code->insns + code->insns_size);
        }
    }
}

// Beyond-DAD: a block is one clause with one list of types, but the VM may enter
// one handler address by several: two ranges that catch different types there, or
// one list with another handler in between (`A->h, B->g, C->h`, from d8 sharing
// equal clauses). Each further way in gets a block of its own, holding the
// move-exception if the handler has one, that runs on into the shared code.
using HandlerTypes = std::set<std::string_view>;

struct Clause {
    uint32_t handler_byte_off;
    HandlerTypes types;
    size_t count = 0;  // handlers of the list it stands for
};

std::vector<Clause> ClausesOf(const ParsedTry& pt) {
    std::vector<Clause> out;
    for (const auto& ph : pt.handlers) {
        if (out.empty() || out.back().handler_byte_off != ph.handler_byte_off)
            out.push_back({ph.handler_byte_off, {}});
        out.back().types.insert(ph.type);
        ++out.back().count;
    }
    // A catch-all catches everything, whatever stands before it.
    for (Clause& c : out)
        if (c.types.count({})) c.types = {{}};
    return out;
}

std::map<uint32_t, std::vector<HandlerTypes>> SharedHandlers(
    const std::vector<ParsedTry>& tries) {
    std::map<uint32_t, std::vector<HandlerTypes>> ways;
    for (const auto& pt : tries)
        for (Clause& c : ClausesOf(pt)) {
            auto& w = ways[c.handler_byte_off];
            if (std::find(w.begin(), w.end(), c.types) == w.end())
                w.push_back(std::move(c.types));
        }
    std::erase_if(ways, [](const auto& e) { return e.second.size() < 2; });
    return ways;
}

void SplitSharedHandlers(MethodSnapshot& snap, std::vector<ParsedTry>& tries,
                         const std::map<uint32_t, std::vector<HandlerTypes>>& shared) {
    std::map<std::pair<uint32_t, HandlerTypes>, uint32_t> entry;
    for (const auto& [off, ways] : shared) {
        const uint32_t id = FindBlockIdForByteOff(snap.blocks, off);
        if (id == UINT32_MAX) continue;
        for (size_t k = 1; k < ways.size(); ++k) {
            RawBlock blk = snap.blocks[id];
            if (blk.ins.empty() || blk.ins.front().opcode != dex::OP_MOVE_EXCEPTION) {
                blk.ins = {};
                blk.last_length_bytes = 0;
                blk.payloads.clear();
                blk.childs = {{ChildEdge::Kind::Fallthrough, id}};
            }
            blk.name += "-" + std::to_string(k);
            entry[{off, ways[k]}] = static_cast<uint32_t>(snap.blocks.size());
            snap.blocks.push_back(std::move(blk));
        }
    }
    for (auto& pt : tries) {
        size_t at = 0;
        for (const Clause& c : ClausesOf(pt)) {
            const auto it = entry.find({c.handler_byte_off, c.types});
            for (size_t k = 0; k < c.count; ++k, ++at)
                if (it != entry.end()) pt.handlers[at].block_id = it->second;
        }
    }
}

uint32_t HandlerBlockId(const MethodSnapshot& snap, const ParsedHandler& ph) {
    return ph.block_id != UINT32_MAX
               ? ph.block_id
               : FindBlockIdForByteOff(snap.blocks, ph.handler_byte_off);
}

void AttachExceptionHandlers(MethodSnapshot& snap,
                             const std::vector<ParsedTry>& tries) {
    // Build per-block handler lists by checking which try-ranges cover each
    // block's start_byte.
    for (RawBlock& blk : snap.blocks) {
        for (const auto& pt : tries) {
            if (blk.start_byte >= pt.start_byte && blk.start_byte < pt.end_byte) {
                for (const auto& ph : pt.handlers) {
                    uint32_t handler_id = HandlerBlockId(snap, ph);
                    if (handler_id != UINT32_MAX) {
                        blk.exception_handlers.push_back(
                            {ph.type, handler_id});
                    }
                }
            }
        }
    }
    // Method-level aggregation
    for (const auto& pt : tries) {
        MethodSnapshot::ExceptionRange er;
        er.start_byte = pt.start_byte;
        er.end_byte = pt.end_byte;
        for (const auto& ph : pt.handlers) {
            uint32_t handler_id = HandlerBlockId(snap, ph);
            if (handler_id != UINT32_MAX) {
                er.handlers.push_back({ph.type, handler_id});
            }
        }
        snap.exceptions.push_back(std::move(er));
    }
}

// ─── metadata population ──────────────────────────────────────────────────

void FillMethodMeta(MethodMeta& meta, IDexCodeSource& src,
                    uint16_t dex_id, uint32_t method_idx) {
    meta.dex_id = dex_id;
    meta.method_idx = method_idx;
    meta.cls_name = std::string(src.GetMethodClassName(dex_id, method_idx));
    meta.name = std::string(src.GetMethodName(dex_id, method_idx));
    meta.proto = src.GetMethodProto(dex_id, method_idx);
    // Split return type: "(...)Type" → Type
    auto paren = meta.proto.rfind(')');
    meta.ret_type = (paren == std::string::npos) ? "V"
                                                  : meta.proto.substr(paren + 1);
    // Use the proper parser, not GetParamsType — see instruction_dispatch.cpp
    // for the rationale (DAD's GetParamsType whitespace-split quirk relies on
    // androguard's space-separated proto, our internal proto is spaceless).
    meta.params_type = ParseParamsType(meta.proto);
    uint32_t flags = src.GetMethodAccessFlags(dex_id, method_idx);
    meta.access = GetAccessMethod(flags);
    // triple: (cls_stripped, name, proto)
    // Strip "L...;" → "..."
    std::string stripped = meta.cls_name;
    if (stripped.size() >= 2 && stripped.front() == 'L'
        && stripped.back() == ';') {
        stripped = stripped.substr(1, stripped.size() - 2);
    }
    meta.triple = {stripped, meta.name, meta.proto};
}

void ComputeLparams(MethodMeta& meta, uint16_t registers_size,
                    uint16_t ins_size) {
    if (ins_size == 0) return;
    int start = static_cast<int>(registers_size) - static_cast<int>(ins_size);
    int num_param = 0;
    bool is_static = std::find(meta.access.begin(), meta.access.end(),
                                "static") != meta.access.end();
    if (!is_static) {
        meta.lparams.push_back(start);
        ++num_param;
    }
    for (const std::string& ptype : meta.params_type) {
        meta.lparams.push_back(start + num_param);
        num_param += static_cast<int>(GetTypeSize(ptype));
    }
}

}  // namespace

// ============================================================================
// MethodSnapshotBuilder::Build
// ============================================================================

std::unique_ptr<MethodSnapshot>
MethodSnapshotBuilder::Build(IDexCodeSource& source,
                             uint16_t dex_id,
                             uint32_t method_idx) {
    auto snap = std::make_unique<MethodSnapshot>();
    FillMethodMeta(snap->meta, source, dex_id, method_idx);

    const dex::Code* code = source.GetMethodCode(dex_id, method_idx);
    if (code == nullptr) {
        // Native/abstract: empty CFG, entry_block_id stays nullopt.
        return snap;
    }
    snap->registers_size = code->registers_size;
    snap->ins_size = code->ins_size;
    ComputeLparams(snap->meta, snap->registers_size, snap->ins_size);

    // 1. Decode all instructions + resolve const-pool.
    DecodePass pass = DecodeAllInsns(code, source, dex_id);

    // 2. Compute leaders.
    ComputeLeaders(pass, code);

    // 3. Parse exception table; handler entries and range ends are also
    // leaders.
    auto tries = ParseExceptions(code, source, dex_id,
                                 source.GetDexImageRange(dex_id).second);
    for (const auto& pt : tries) {
        pass.leader_byte_offs.insert(pt.start_byte);
        for (const auto& ph : pt.handlers) {
            pass.leader_byte_offs.insert(ph.handler_byte_off);
        }
    }
    AddTryEndLeaders(pass, tries);
    const auto shared = SharedHandlers(tries);
    for (const auto& [off, ways] : shared) {
        const auto it = std::lower_bound(
            pass.ins.begin(), pass.ins.end(), off,
            [](const RawIns& ri, uint32_t o) { return ri.byte_off < o; });
        // Not always AT `off`: a handler may point inside an instruction (dexllm#77).
        if (it != pass.ins.end() && it->opcode == dex::OP_MOVE_EXCEPTION && it + 1 != pass.ins.end())
            pass.leader_byte_offs.insert((it + 1)->byte_off);
    }

    // 4. Finalize ins_storage (pointer-stable from here).
    snap->ins_storage = std::move(pass.ins);

    // 5. Split into blocks (uses ins_storage; spans become pointer-stable).
    SplitIntoBlocks(*snap, pass);

    std::set<uint32_t> handler_offs;
    for (const auto& pt : tries)
        for (const auto& ph : pt.handlers)
            handler_offs.insert(ph.handler_byte_off);

    // 6. Compute CFG edges and attach payloads.
    ComputeChildEdges(*snap, pass, code, handler_offs);

    SplitSharedHandlers(*snap, tries, shared);

    // 7. Attach exception handlers per block + aggregate method-level.
    AttachExceptionHandlers(*snap, tries);

    // A code item can legally carry NO decodable instruction: `insns_size == 0`,
    // or a body that is nothing but switch/fill-array payloads (DecodeAllInsns
    // skips those). Not a gate gap — ART's STRUCTURAL verifier, the
    // DexFileVerifier this port mirrors, accepts a zero-opcode code item too
    // (CheckIntraCodeItem :1726); what rejects one is the runtime
    // method_verifier (:1734, "code item has no opcode"), the 6032-line pass
    // deliberately not vendored. There is nothing to build from, so leave
    // entry_block_id unset and let DvMethod::Process fall to the same
    // signature-only path abstract/native methods take (dexllm#73).
    //
    // The predicate is `ins_storage`, NOT `blocks`. They differ: stage 3 seeds a
    // leader per try-range START, so a payload-only body WITH a try table
    // produces blocks — every one of them with an empty `ins` span — and those
    // rendered an empty `try { } catch { }` for a method that has no
    // instruction at all, which is the fabrication this path exists to refuse.
    // `blocks.empty()` implies `ins_storage.empty()` but not the reverse, so the
    // weaker predicate is the one that matches the rule stated on the field.
    //
    // The entry is the block that CONTAINS the first decodable instruction, not
    // block 0 (dexllm#75). Block 0 is the LOWEST LEADER, and stage 2 seeds a
    // leader per branch target while stage 3 seeds one per try-range start and
    // per handler address — any of which may sit BELOW the first instruction
    // when the code item opens with a payload. Block 0 is then an empty span,
    // it gets no successor from ComputeChildEdges (which skips a block with no
    // last instruction), and naming it the entry dropped the entire body: the
    // Java view rendered `{ }` for a method whose smali listing shows real
    // instructions. The two rules AGREE wherever the old one was right, and the
    // equivalence is exact rather than empirical: `ins_storage.front().byte_off`
    // is itself a leader, so `leaders[0] <= it`, and block 0 holds the first
    // instruction iff `leaders[0] == it` — i.e. block 0 is non-empty iff it IS
    // the block this looks up.
    if (!snap->ins_storage.empty()) {
        const uint32_t first_off = snap->ins_storage.front().byte_off;
        const uint32_t entry = FindBlockIdForByteOff(snap->blocks, first_off);
        // The first instruction's offset was inserted as a leader by
        // ComputeLeaders and every leader starts a block, so this cannot miss.
        if (entry == UINT32_MAX) {
            throw std::runtime_error(
                "MethodSnapshotBuilder: first instruction starts no block");
        }
        snap->entry_block_id = entry;
        snap->entry_not_at_offset_zero = (first_off != 0);
    } else {
        snap->code_without_instructions = true;
    }
    return snap;
}

}  // namespace dexkit::dad
