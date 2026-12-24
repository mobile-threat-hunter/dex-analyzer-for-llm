// Beyond-DAD (dexllm#135, dexllm#136): the reference type each register version
// is declared with, from the class hierarchy.
#pragma once

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "dataflow.h"
#include "graph.h"
#include "instruction.h"

namespace dexkit::dad {

// `IDexCodeSource::DirectSupertypes`, injected (see decompile.h). Unset means
// no class is known.
using DirectSupertypesFn =
    std::function<std::optional<std::vector<std::string>>(std::string_view)>;

// Tells each load of a number which array it reads: int / float and long / double
// share an opcode, and by the time the versions are typed the register of the array
// may be declared as another it held. Runs on the registers, before SplitVariables.
void RecordNumberArrays(
    Graph& graph, const ChainMap& ud, const std::string& cls_name,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes);

// Gives every version whose definitions are all references the most specific
// type that every one of them is and that every use of it accepts, or
// `Object`, which the emitters cast at each use, when no one type is both.
// The type a version already has is kept when it is such a type.
//
// `ud` is keyed by the graph as it is now; `cls_name` is the type of `this`.
// A parameter keeps its declared type.
void JoinReferenceTypes(
    Graph& graph, const std::unordered_map<int, IRFormPtr>& lvars,
    const ChainMap& ud, const std::string& cls_name, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes);

// A register that holds a reference parameter is given a value the parameter's
// declared type does not take (`Object q = s; if (b) q = obj();`), or is used as
// something that type is not (`CharSequence p; ... p = sb; p.append(1);`). The merged
// value becomes a local that starts as a copy of the parameter; writing it into
// the parameter would need a cast the bytecode does not have.
// Returns true when it changed the graph (the caller recomputes the chains).
bool MaterializeReferenceParams(
    Graph& graph, std::unordered_map<int, IRFormPtr>& lvars, const ChainMap& ud,
    const std::string& cls_name, const std::string& ret_type,
    const std::unordered_map<std::string, std::string>& declared_params,
    const DirectSupertypesFn& supertypes);

// A value tested against, or cast to, a class its declared type can never be
// (`ints instanceof String`) goes through `Object`, as javac asks. Runs on the
// finished expressions, whose operand may be any value.
void CastImpossibleTests(Graph& graph, const DirectSupertypesFn& supertypes);

}  // namespace dexkit::dad
