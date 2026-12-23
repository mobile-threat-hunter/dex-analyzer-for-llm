// flow.h — the method's control flow before structuring, and a check that a
// statement tree (region.h) says the same thing.
//
// Beyond-DAD. DAD has no notion of a wrong structure: whatever its walk leaves
// out is simply missing from the Java. CaptureFlow records, after the dataflow
// passes and before IdentifyStructures rewires the graph, what each block does
// and where it goes; CheckRegions replays the tree against that record.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "graph.h"
#include "region.h"

namespace dexkit::dad {

struct Flow {
    enum class Kind { Stmt, Cond, Switch, Return, Throw };
    struct Handler {
        std::vector<std::string> types;  // empty: catches everything
        int target = -1;
    };
    struct Node {
        Kind kind = Kind::Stmt;
        BasicBlock* block = nullptr;
        std::vector<IRFormPtr> ins;  // without the test of a Cond / Switch
        IRFormPtr test;
        std::string op;       // Cond: the operator when captured
        int next = -1;        // Stmt
        int on_true = -1, on_false = -1;                       // Cond
        std::vector<std::pair<std::vector<int64_t>, int>> cases;  // Switch
        int fallback = -1;                                     // Switch default
        std::vector<Handler> handlers;  // in search order
        // The throw of a handler that catches everything only to throw it
        // again (a `synchronized` body's, whose monitor-exit is not written).
        // No block lists such a handler.
        bool rethrows = false;
    };
    std::vector<Node> nodes;
    std::unordered_map<const NodeBase*, int> index;
    int entry = -1;
    bool initializer = false;  // a `<clinit>`, where no `return` can be written
};

std::shared_ptr<const Flow> CaptureFlow(const Graph& graph, bool initializer);

// The operator of a conditional expression; "" for anything else.
const std::string& TestOp(const IRForm* test);

// What an instruction can raise: a linkage error, also a null dereference and
// the like, or anything a callee throws.
enum class Raises { Nothing, Error, Unchecked, Anything };
Raises MayThrow(const IRForm& ins);
// The same for the outermost operation alone, its operands left out.
Raises RaisedBy(const IRForm& ins);

// The variable a move-exception sets or a throw raises.
Variable* Operand(const RefExpression& r);

// What an instruction list writes: a clause's `catch (T v)` is its
// move-exception, and a void `return` is the end of the body.
std::vector<const IRForm*> Written(const std::vector<IRFormPtr>& ins);

// Whether a clause naming `types` can see what is raised.
bool CatchesAll(const std::vector<std::string>& types);
bool Sees(const std::vector<std::string>& types, Raises raises);

// "" when `root` runs the same instructions as `flow` on every path, including
// into the same handlers; otherwise what differs first, for diagnosis.
std::string CheckRegions(const Flow& flow, const Region& root);

// "" when every variable of `root` is in scope where it is named; otherwise the
// first that is not. PlaceDeclarations works on the graph, where a variable the
// test of a do-while reads looks declared by the loop's body.
std::string CheckScopes(const Region& root);

// A tree built from `flow` alone (restructure.cpp); nullptr, with the reason in
// `why`, when it has none.
std::unique_ptr<Region> Restructure(const Flow& flow, std::string* why = nullptr);

}  // namespace dexkit::dad
