// region.h — the statement tree of a decompiled method body.
//
// Beyond-DAD. DAD's two emitters (writer.py, dast.py) each walk the structured
// graph and decide, while printing, which Java statement a node becomes. The
// port kept both walks, and every flow rule added since (dexllm#113, #138,
// #139, #141) had to be written twice and kept in step by hand. PlanRegions is
// that walk, once: it decides, and records what it decided as a tree. The text
// Writer and the AST JSONWriter only render the tree, so they cannot disagree
// about control flow, and the tree can be checked before anything is written.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "basic_blocks.h"
#include "graph.h"

namespace dexkit::dad {

// A test as written at one place. The graph's conditions carry their polarity
// in place and are negated as the walk goes, and one block's test can be
// written twice (a do-while latch, as the loop's test and as an `if` on a path
// that reaches it another way) -- so a Region keeps its own copy.
struct Test {
    IRFormPtr leaf;  // one comparison; nullptr for a compound
    const CondBlock* origin = nullptr;  // leaf: the block it ends
    bool isand = false;
    std::unique_ptr<Test> left, right;

    // D-3: the instruction the header line maps to (the last comparison).
    const IRForm* ReprIns() const {
        const Test* t = this;
        while (t->right) t = t->right.get();
        return t->leaf.get();
    }
};

struct Region {
    enum class Kind {
        Seq,     // kids in order
        Decl,    // `T v;`, nothing when the variable is already declared
        Stmts,   // the instructions of one basic block (statement/return/throw)
        If,      // cond ? kids[0] : kids[1]
        Loop,    // kids[0] is the body
        Switch,  // kids are the case bodies, `cases` their labels
        Try,     // kids[0] is the body, kids[1..] the clauses of `catches`
        Block,   // kids[0] in a labeled block, which a `break` leaves
        Jump,    // `break` / `continue`, labeled or not, to `target`
    };
    enum class LoopKind { Pretest, Posttest, Endless };
    struct Case {
        std::vector<int64_t> keys;
        bool is_default = false;
    };

    explicit Region(Kind k) : kind(k) {}
    Region* Add(Kind k) {
        kids.push_back(std::make_unique<Region>(k));
        return kids.back().get();
    }

    Kind kind;
    std::vector<std::unique_ptr<Region>> kids;

    // Stmts: the block written, and the instructions of it written here. No
    // block: a clause's assignment of its exception to the handler's variable.
    // Switch: the SwitchBlock, whose tested value is `ins`' only entry.
    BasicBlock* node = nullptr;
    std::vector<IRFormPtr> ins;
    // Stmts: completing here ends the method, so a `<clinit>`'s `return` -- not
    // legal in an initializer (JLS 8.7) -- can be left out.
    bool tail = false;

    Variable* var = nullptr;  // Decl

    std::unique_ptr<Test> test;  // If, Loop (none for an endless one)
    // If: both branches reach the same code; kids[0] is that code and the test
    // is written as a comment (DAD writer.py:285).
    bool same_target = false;
    // If: kids[0] is the jump out of the loop and kids[1] the rest of the loop
    // body, which the text writes after the `if` and the AST as its else.
    bool exit_form = false;
    // If: the text writes no `else` (the arm holds nothing); the AST keeps an
    // empty block when kids[1] exists.
    bool no_else = false;

    LoopKind loop = LoopKind::Endless;
    std::string label;  // Loop, Switch, Block: set when a labeled jump names it

    std::vector<Case> cases;                   // Switch
    std::vector<const CatchBlock*> catches;    // Try
    std::vector<std::shared_ptr<CatchBlock>> own;  // those the graph does not own

    const Region* target = nullptr;  // Jump
    bool is_continue = false;        // Jump
    std::string text;                // Jump: `break`, `continue loop0`, ...

    // The root: whether the tree runs what the bytecode does. Both emitters mark
    // a method whose tree does not (an irreducible body has none that would).
    bool matches = true;
};

// The method body, structured. Mutates the graph the way DAD's walk does
// (negating a test and swapping its branches), so run it once per graph.
// Throws std::runtime_error on a graph nested too deep to walk.
std::unique_ptr<Region> PlanRegions(const Graph& graph);

// Takes out what no path reaches, an error to javac (JLS 14.22), and the labels
// only that named. DAD's walk writes a `break` after every case and cannot know
// that a nested switch never completes (dexllm#143). `code`: statements too, not
// only jumps -- not for a plan that may have misplaced them. Returns what it
// took out.
std::vector<std::unique_ptr<Region>> Prune(Region& root, bool initializer, bool code);

}  // namespace dexkit::dad
