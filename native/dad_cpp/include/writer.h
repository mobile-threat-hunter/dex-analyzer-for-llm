// writer.h — C++ port of androguard DAD writer.py
// DAD: androguard/decompiler/writer.py
//
// Emits Java source from a structured CFG + IR. Uses dynamic_cast-based
// dispatch in `EmitExpr` rather than the Visitor pattern — DAD's Python
// duck-typed visit_X dispatch becomes a switch on IRForm subtype here.
// Output parity is the contract; how we dispatch is implementation detail.
//
// PORT STATUS: ported (subset of writer.py — block structure + common
//   expressions). Full DAD parity (47 visit methods + buffer2 extended
//   output) deferred.

#pragma once

#include <memory>
#include <ostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#include "basic_blocks.h"
#include "graph.h"
#include "instruction.h"
#include "method_snapshot.h"
#include "node.h"
#include "region.h"

namespace dexkit::dad {

class WriterImpl;  // visitor.cpp-side impl, friend below

class Writer {
public:
    // `snap` and `graph` are borrowed; caller ensures lifetime.
    Writer(const MethodSnapshot* snap, const Graph* graph);

    friend class WriterImpl;

    // Top-level entry — emits the full method (signature + body).
    void WriteMethod();

    // Final source string.
    std::string str() const { return buffer_; }

    // D-3 (dexllm#1) — (java_line_1based, dex_byte_offset) pairs harvested as a
    // side-effect of WriteMethod. One entry per line (first-anchor-wins). Lines
    // with no underlying RawIns (closing braces, `while(true)`, blank lines)
    // simply don't appear. Observe-only — never mutates buffer_, so DAD-faithful
    // text output stays byte-identical.
    const std::vector<std::pair<uint32_t, uint32_t>>& pc_map() const {
        return pc_map_;
    }

private:
    // ─── Region-level emission ───────────────────────────────────────────
    void WriteRegion(const Region& r);
    void WriteBlock(const Region& r);  // one indent in
    void WriteTest(const Test& t);
    void WriteIf(const Region& r);
    void WriteLoop(const Region& r);
    void WriteSwitch(const Region& r);
    void WriteTry(const Region& r);

    // ─── IR-level emission ───────────────────────────────────────────────
    // Emits a statement form (no trailing semicolon — VisitIns adds it).
    void VisitIns(const IRFormPtr& ins);
    // Emits an expression form.
    void EmitExpr(IRForm* op);

    // ─── Utilities ───────────────────────────────────────────────────────
    void WriteIndent();
    void Write(std::string_view s) {
        buffer_.append(s);
        // D-3 — track the current 1-based output line for pc_map harvesting.
        for (char c : s)
            if (c == '\n') ++current_line_;
    }

    // D-3 — record (line ↔ ir's dex offset). First-anchor-wins: skips when ir
    // is synthesized (UINT32_MAX) or `line` already has an entry. `line` is
    // passed explicitly so statement callers can stamp the line where the node
    // STARTED emitting (current_line_ may have advanced past it after a trailing
    // newline). Header callers pass current_line_ (they emit on the spot).
    void RecordLineAt(uint32_t line, const IRForm* ir) {
        if (!ir || ir->source_byte_off == UINT32_MAX) return;
        if (!pc_map_.empty() && pc_map_.back().first == line) return;
        pc_map_.emplace_back(line, ir->source_byte_off);
    }
    void RecordLine(const IRForm* ir) { RecordLineAt(current_line_, ir); }
    void IncIndent(int n = 1) { indent_ += 4 * n; }
    void DecIndent(int n = 1) { indent_ -= 4 * n; }
    std::string Space() const { return std::string(indent_, ' '); }
    void EndIns() { Write(";\n"); }

    // Compute Java type from Dalvik descriptor — wraps util::GetType.
    std::string JavaType(std::string_view desc);

    // Resolve IRForm from var_map by id; nullptr if missing.
    IRForm* MapGet(const IRForm* owner, const std::string& key);

    // ─── State ───────────────────────────────────────────────────────────
    const MethodSnapshot* snap_;
    const Graph* graph_;
    std::string buffer_;
    int indent_ = 0;

    // D-3 — pc_map harvest state.
    uint32_t current_line_ = 1;
    std::vector<std::pair<uint32_t, uint32_t>> pc_map_;

    bool is_constructor_ = false;
    // Beyond-DAD: <clinit> (static initializer) carries ACC_CONSTRUCTOR in dex,
    // so DAD renders it as `static <ClassName>()` with a trailing `return;` —
    // both invalid Java (a static init is a `static { }` block; `return` is a
    // compile error inside an initializer, JLS §8.7). Set in WriteMethod;
    // consumed by the header emission and visit_return_void.
    bool is_clinit_ = false;
    // Region::tail of the block being written; read by visit_return_void, for a
    // `<clinit>` only.
    bool tail_pos_ = false;
    // DAD: writer.py: self.skip — set by visit_invoke when ThisParam.<init>()
    // is elided. Consumed by the NEXT write_ind which suppresses its indent.
    // Lives on Writer (persistent) so it carries across VisitIns calls.
    bool skip_ = false;
};

// String-literal escape helper (DAD: writer.py:757). Public for Writer-free
// callers (e.g., tests that format Java literals directly).
std::string EscapeJavaString(std::string_view raw);

// A `long` literal (dexllm#92). Every J-typed value carries the `L` suffix, not
// only one outside the int range: a bare `220` at a `(J)` parameter binds an
// `(I)` overload when one exists (JLS 15.12.2), so the suffix states the type
// the bytecode used, not merely what the lexer needs. The rule is decided by the
// TYPE, never by the value; it is the spelling DAD's dast.py:613 `literal_long`
// already gives the AST, so the text and the AST agree. Shared by the Writer and
// the static-initializer decoder (core_ext), so the rule is read once.
// Long.MIN_VALUE renders as `-9223372036854775808L`, which is valid Java (the
// one literal unary minus may apply to); a named-constant spelling is #89's call.
std::string FormatLongLiteral(int64_t value);

// A `float` literal, in the digits that round-trip a binary32.
std::string FormatFloatLiteral(float value);

// A `double` literal (dexllm#118), in the digits that round-trip a binary64. Like
// the other two it is shared by the Writer and the static-initializer decoder. A
// whole value is written with its point, as the AST has it (`1e+17` needs none):
// `-0` is the int 0 and loses the sign, `1 / 2` is an int division, `10000000000`
// is no int at all, and a bare `1` picks an `(I)` overload.
std::string FormatDoubleLiteral(double value);

}  // namespace dexkit::dad
