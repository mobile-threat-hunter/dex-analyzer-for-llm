// region.cpp — see region.h.
//
// DAD: writer.py:171-448 / dast.py:120-330, the node walk.

#include "region.h"

#include <algorithm>
#include <exception>
#include <stdexcept>
#include <unordered_set>

#include "dataflow.h"  // ScopeEscapingDefs (dexllm#122)
#include "flow.h"
#include "jump_scopes.h"

namespace dexkit::dad {

namespace {

std::unique_ptr<Test> CopyTest(CondBlock* node);

std::unique_ptr<Test> CopyTest(Condition& cond);

std::unique_ptr<Test> CopyTest(Condition::Operand* op) {
    if (auto* b = dynamic_cast<CondBlockOperand*>(op)) return CopyTest(b->block());
    if (auto* c = dynamic_cast<ConditionOperand*>(op))
        if (c->cond()) return CopyTest(*c->cond());
    return std::make_unique<Test>();
}

std::unique_ptr<Test> CopyTest(Condition& cond) {
    auto t = std::make_unique<Test>();
    t->isand = cond.isand;
    // DAD writer.py:357 / dast.py:101 negate the first operand while printing.
    if (cond.isnot) cond.cond1->neg();
    t->left = CopyTest(cond.cond1.get());
    if (cond.isnot) cond.cond1->neg();
    t->right = CopyTest(cond.cond2.get());
    return t;
}

// The test `node` branches on, in its current polarity.
bool MayThrow(const Test& t) {
    if (t.left) return MayThrow(*t.left) || MayThrow(*t.right);
    return t.leaf && dad::MayThrow(*t.leaf) != Raises::Nothing;
}

std::unique_ptr<Test> CopyTest(CondBlock* node) {
    if (auto* sc = dynamic_cast<ShortCircuitBlock*>(node)) return CopyTest(*sc->cond);
    if (auto* lp = dynamic_cast<LoopBlock*>(node)) {
        if (lp->cond) return CopyTest(*lp->cond);
        return CopyTest(lp->cond_block);
    }
    auto t = std::make_unique<Test>();
    t->origin = node;
    if (!node || node->get_ins().size() != 1) return t;
    t->leaf = node->get_ins().back();
    if (auto* c = dynamic_cast<ConditionalExpression*>(t->leaf.get()))
        t->leaf = std::make_shared<ConditionalExpression>(*c);
    else if (auto* z = dynamic_cast<ConditionalZExpression*>(t->leaf.get()))
        t->leaf = std::make_shared<ConditionalZExpression>(*z);
    return t;
}

class Planner {
public:
    explicit Planner(const Graph& graph) : graph_(&graph) {}

    std::unique_ptr<Region> Run() {
        auto root = std::make_unique<Region>(Region::Kind::Seq);
        root_ = root.get();
        cur_ = root_;
        tail_pos_ = true;  // the body's top-level chain is in tail position
        VisitNode(graph_->entry);
        return root;
    }

private:
    bool EmitsNothing(NodeBase* node) const;
    bool IsContinue(NodeBase* node) const;
    bool FollowEndsBody(NodeBase* follow) const;
    bool FallsToNextCase(NodeBase* n) const;
    void VisitNode(NodeBase* node);
    void VisitOne(NodeBase* node);
    void PlanStatement(StatementBlock* stmt);
    void PlanIf(CondBlock* cond);
    void PlanLoop(LoopBlock* loop);
    void PlanSwitch(SwitchBlock* sw);
    void PlanTry(TryBlock* tb);

    const struct ScopeIndex* ScopeIndexFor() {
        if (!scope_index_) scope_index_ = BuildScopeIndex(*graph_);
        return scope_index_.get();
    }

    void AddStmts(BasicBlock* node, std::vector<IRFormPtr> ins) {
        Region* r = cur_->Add(Region::Kind::Stmts);
        r->node = node;
        r->ins = std::move(ins);
        r->tail = tail_pos_;
    }
    void AddDecl(Variable* v) {
        if (v) cur_->Add(Region::Kind::Decl)->var = v;
    }
    void AddJump(JumpScopes::Jump j) {
        Region* r = cur_->Add(Region::Kind::Jump);
        r->text = std::move(j.text);
        r->target = j.target;
        r->is_continue = j.is_continue;
    }
    // A bare `break` out of the innermost switch.
    void AddCaseBreak() { AddJump(jumps_.LeaveInnermost()); }
    // Runs `body` with a new child of `parent` as the sequence written to.
    template <class F>
    void Scope(Region* parent, F&& body) {
        Region* saved = cur_;
        cur_ = parent->Add(Region::Kind::Seq);
        body();
        cur_ = saved;
    }

    const Graph* graph_;
    Region* root_ = nullptr;
    Region* cur_ = nullptr;
    std::shared_ptr<const struct ScopeIndex> scope_index_;
    int depth_ = 0;  // VisitNode recursion depth (stack-overflow guard)
    int visits_ = 0;
    size_t copied_ = 0;  // instructions of blocks written again
    NodeBase* then_ = nullptr;  // what VisitOne leaves for VisitNode to go on with

    // Structural follow stacks (DAD: writer.loop_follow / if_follow / ...).
    std::vector<NodeBase*> loop_follow_{nullptr};
    std::vector<NodeBase*> if_follow_{nullptr};
    std::vector<NodeBase*> switch_follow_{nullptr};
    std::vector<NodeBase*> latch_node_{nullptr};
    std::vector<NodeBase*> try_follow_{nullptr};
    // Beyond-DAD (dexllm#138): the LoopBlock whose header a back edge reaches
    // as `continue` -- an endless or pretest loop; nullptr for a posttest one,
    // whose back edge is its latch. loop_tail_: falling off here reaches that
    // back edge, so the edge needs no statement (see VisitNode).
    std::vector<NodeBase*> loop_head_{nullptr};
    bool loop_tail_ = false;
    // dexllm#139 / dexllm#141: loops and switches, for labeled break/continue.
    JumpScopes jumps_;
    std::unordered_set<NodeBase*> written_latches_;  // posttest tests written
    // loop_follow_.size() when the current switch case began (dexllm#138)
    size_t case_loop_depth_ = static_cast<size_t>(-1);
    std::unordered_set<NodeBase*> visited_;
    NodeBase* next_case_ = nullptr;
    // dexllm#138: control reaches the end of what has been written.
    bool need_break_ = true;
    // TAIL POSITION — true while planning a statement whose completion ends the
    // method with no further code on any path (structural, tracked through the
    // Plan* recursion). A <clinit>'s return-void is dropped iff it is in tail
    // position: fall-through is then equivalent to `return`, and `return` is
    // illegal in an initializer (JLS §8.7). Propagated true through the
    // top-level statement chain and into if/else branches whose `if` has NO
    // follow (the if is itself the tail); set false inside loops / switch / try
    // and non-tail branches, so a genuinely-early return (code executes after
    // it) is KEPT DAD-faithful. Only READ for a <clinit>.
    bool tail_pos_ = false;
};

// dexllm#138: the join node after an if / switch / try writes nothing at this
// point -- none, the loop exit, the header, or code already written -- so
// leaving the construct ends the loop body's chain here.
bool Planner::FollowEndsBody(NodeBase* follow) const {
    if (!follow || follow == loop_follow_.back() || follow == loop_head_.back())
        return true;
    auto* fn = dynamic_cast<Node*>(follow);
    return fn && !fn->type.is_return() && visited_.count(follow);
}

// dexllm#138: `n` runs straight into the next switch case -- the path
// PlanStatement ends with need_break_ = false so the case falls through. Only
// at the case's own level: inside a loop in the case a `break` would leave the
// loop instead.
bool Planner::FallsToNextCase(NodeBase* n) const {
    if (!next_case_ || loop_follow_.size() != case_loop_depth_) return false;
    for (int i = 0; n && i < 64; ++i) {
        if (n == next_case_) return true;
        if (!dynamic_cast<StatementBlock*>(n) || visited_.count(n)) return false;
        auto s = graph_->sucs(n);
        if (s.size() != 1) return false;
        n = s[0];
    }
    return false;
}

// dexllm#141: a back edge to an OUTER loop's header is a jump wherever it is
// written -- falling off reaches only the innermost loop's back edge.
bool Planner::IsContinue(NodeBase* node) const {
    if (!node || !visited_.count(node)) return false;
    return (node == loop_head_.back() && !loop_tail_) || jumps_.IsOuterHead(node);
}

// True when VisitNode(node) would return before planning anything — the same
// early-return conditions, in the same order.
bool Planner::EmitsNothing(NodeBase* node) const {
    if (!node) return true;
    if (node == if_follow_.back() || node == switch_follow_.back() ||
        node == loop_follow_.back() || node == latch_node_.back() ||
        node == try_follow_.back()) return true;
    if (IsContinue(node)) return false;
    auto* nn = dynamic_cast<Node*>(node);
    return nn && !nn->type.is_return() && visited_.count(node);
}

void Planner::VisitNode(NodeBase* node) {
    if (!node) return;
    // The graph DFS/post_order passes are iterative to avoid stack overflow on
    // large CFGs, but this structural walk recurses (PlanIf/PlanLoop/... ->
    // VisitNode). A crafted method with thousands of nested if/follow blocks would
    // overflow the native stack — an uncatchable SIGSEGV that the per-method
    // try/catch and safe.py's hang-only wrapper cannot contain. Cap the depth and
    // throw so decompiler.cpp's catch turns it into an empty decompile. Real
    // methods nest far below this (DAD's effective Python recursion limit is ~1k).
    // The emitters recurse over the tree built here, which nests no deeper. Code
    // that follows is not nested, and is walked by the loop below.
    struct DepthGuard {
        int& d;
        explicit DepthGuard(int& x) : d(x) { ++d; }
        ~DepthGuard() { --d; }
    } depth_guard(depth_);
    if (depth_ > 2000) {
        throw std::runtime_error("decompile: structured emit recursion too deep");
    }
    while (node) {
        // DAD's follow links can form a cycle: this walk would not end.
        if (++visits_ > 200000) {
            throw std::runtime_error("decompile: structured emit does not end");
        }
        then_ = nullptr;
        VisitOne(node);
        node = then_;
    }
    then_ = nullptr;
}

void Planner::VisitOne(NodeBase* node) {
    if (node == if_follow_.back() || node == switch_follow_.back() ||
        node == loop_follow_.back() || node == latch_node_.back() ||
        node == try_follow_.back()) return;
    // Beyond-DAD (dexllm#138): a back edge to the enclosing loop's header from
    // a point that does not fall off the end of the body. DAD has no
    // `continue`: the visited header emitted nothing and the edge read as
    // falling through to whatever the walk wrote next (an if's join code).
    // Like a return, it ends a switch case, which then takes no `break`.
    if (IsContinue(node)) {
        need_break_ = false;
        AddJump(jumps_.Continue(node));
        return;
    }
    auto* nn = dynamic_cast<Node*>(node);
    if (nn && !nn->type.is_return() && visited_.count(node)) return;
    if (!visited_.insert(node).second) {
        // DAD writes a returning block again wherever it is reached.
        if (auto* bb = dynamic_cast<BasicBlock*>(node)) copied_ += bb->get_ins().size();
        if (copied_ > 200000) throw std::runtime_error("decompile: output too large");
    }

    if (auto* bb = dynamic_cast<BasicBlock*>(node)) {
        for (const auto& var : bb->var_to_declare)
            AddDecl(dynamic_cast<Variable*>(var.get()));
    }

    if (auto* x = dynamic_cast<StatementBlock*>(node)) { PlanStatement(x); return; }
    if (auto* x = dynamic_cast<ReturnBlock*>(node)) {
        need_break_ = false;
        AddStmts(x, x->get_ins());
        return;
    }
    if (auto* x = dynamic_cast<ThrowBlock*>(node)) {
        need_break_ = false;  // dexllm#138: a throw ends the case like a return
        AddStmts(x, x->get_ins());
        return;
    }
    if (auto* x = dynamic_cast<LoopBlock*>(node))      { PlanLoop(x); return; }
    if (auto* x = dynamic_cast<CondBlock*>(node))      { PlanIf(x); return; }
    if (auto* x = dynamic_cast<SwitchBlock*>(node))    { PlanSwitch(x); return; }
    if (auto* x = dynamic_cast<TryBlock*>(node))       { PlanTry(x); return; }
}

void Planner::PlanStatement(StatementBlock* stmt) {
    auto sucs = graph_->sucs(stmt);
    AddStmts(stmt, stmt->get_ins());
    if (sucs.size() == 1) {
        if (sucs[0] == loop_follow_.back()) {
            // dexllm#139: control does not reach past a loop exit, so a switch
            // case ending here takes no `break` of its own after it.
            need_break_ = false;
            AddJump(jumps_.Break(sucs[0]));
        } else if (sucs[0] == next_case_) {
            need_break_ = false;
        } else {
            then_ = sucs[0];
        }
    }
}

void Planner::PlanIf(CondBlock* cond) {
    // Tail position (for the <clinit> return-void drop): the `if`'s branches are
    // in tail position only if the `if` itself is (entry_tail) AND has no follow
    // (nothing runs after the if/else join). Restore to entry_tail for the
    // follow visit. Conservative on the special forms below (false).
    const bool entry_tail = tail_pos_;
    Region* r = cur_->Add(Region::Kind::If);
    r->node = cond;
    if (cond->false_branch == cond->true_branch) {
        // DAD writer.py:285-306 — when both branches point to the same code,
        // emit a comment explaining the situation, the commented condition,
        // then the body inline, then a closing comment. This documents the
        // unreachable-else without producing dead Java.
        r->test = CopyTest(cond);
        if (MayThrow(*r->test)) {
            // Beyond-DAD: this test does something, and a comment would not.
            Scope(r, [] {});
            then_ = cond->true_branch;
            return;
        }
        r->same_target = true;
        tail_pos_ = false;
        Scope(r, [&] { VisitNode(cond->true_branch); });
        tail_pos_ = entry_tail;
        return;
    }
    // DAD writer.py:318-328 — break form. When a branch of this if leaves the
    // enclosing loop (targets loop_follow), emit `if (cond) { break; }` and then
    // continue with the in-loop branch. Without this the loop-exit edge produced
    // an empty `if (cond) {}` with the break silently dropped.
    NodeBase* loop_follow = loop_follow_.back();
    if (loop_follow != nullptr && cond->false_branch == loop_follow) {
        cond->neg();
        std::swap(cond->true_branch, cond->false_branch);
    }
    if (loop_follow != nullptr &&
        (cond->true_branch == loop_follow || cond->false_branch == loop_follow)) {
        r->exit_form = true;
        r->test = CopyTest(cond);
        Scope(r, [&] { AddJump(jumps_.Break(loop_follow)); });
        tail_pos_ = entry_tail;  // the in-loop remainder inherits the if's tail
        Scope(r, [&] { VisitNode(cond->false_branch); });
        return;
    }
    NodeBase* follow = nullptr;
    auto it = cond->follow.find("if");
    if (it != cond->follow.end()) follow = it->second;
    // Branches are in tail position iff the if is AND there's no join code after.
    const bool branch_tail = entry_tail && (follow == nullptr);

    // DAD writer.py:352-363 — an if with NO follow (no join code after it)
    // visits BOTH arms unconditionally: no swap, no `if_follow` push, no
    // visited check on the false arm (dexllm#113: a false arm that is a
    // ReturnBlock already reached through the true arm is written again).
    if (follow == nullptr) {
        r->test = CopyTest(cond);
        // dexllm#138: need_break_ is "control reaches the end of what has been
        // written". Each arm starts reachable, and the if completes normally
        // when either arm does -- DAD let the LAST jump written in either arm
        // decide, so `if (c) return;` (or `continue;`) took the switch case's
        // `break;` with it.
        // When exactly one arm falls into the next case, the other one's
        // normal completion is a `break` of its own: one after the if would
        // stop the falling arm too.
        const bool t_falls = FallsToNextCase(cond->true_branch);
        const bool f_falls = FallsToNextCase(cond->false_branch);
        const bool split = t_falls != f_falls;
        auto arm = [&](NodeBase* branch, bool falls) {
            need_break_ = true;
            tail_pos_ = branch_tail;
            Scope(r, [&] {
                VisitNode(branch);
                if (split && !falls && need_break_) {
                    AddCaseBreak();
                    need_break_ = false;
                }
            });
        };
        arm(cond->true_branch, t_falls);
        const bool reach = need_break_;
        // DAD writes `} else {` unconditionally, so an arm VisitNode would emit
        // nothing for (a follow guard, or an already-visited non-return block)
        // renders as an empty `} else { }`. The text omits only that empty arm;
        // the AST keeps an empty block, which says the same thing.
        const bool nothing = EmitsNothing(cond->false_branch);
        arm(cond->false_branch, f_falls);
        r->no_else = nothing && r->kids[1]->kids.empty();
        need_break_ = reach || need_break_;
        tail_pos_ = entry_tail;
        return;
    }

    // DAD: writer.py:319-326 — if the true branch goes straight to the follow
    // (or to next_case inside a switch body), negate the condition and swap
    // branches so we emit `if (cond) { body }` instead of
    // `if (!cond) { } else { body }`. Also fires for the `cond.num > true.num`
    // ordering heuristic (true branch would be a backward jump).
    // dexllm#138: an arm falls off into the loop's back edge only when the
    // join code after the if writes nothing (no follow, or the loop exit).
    const bool entry_ltail = loop_tail_;
    const bool arm_ltail = entry_ltail && FollowEndsBody(follow);
    if (cond->true_branch != nullptr) {
        bool true_is_follow = (cond->true_branch == follow);
        bool true_is_next_case = (cond->true_branch == next_case_);
        bool backward_true = cond->num > cond->true_branch->num;
        // dexllm#138: a back edge to the loop header is backward, but beside a
        // false-branch follow it is a `continue` arm; swapping it into the
        // false position leaves it where no arm is written.
        // dexllm#141: the same for an outer loop's header, which is a jump
        // (`continue loopN`) wherever it is written.
        if (backward_true && cond->false_branch == follow &&
            visited_.count(cond->true_branch) &&
            ((!arm_ltail && cond->true_branch == loop_head_.back()) ||
             jumps_.IsOuterHead(cond->true_branch)))
            backward_true = false;
        if (true_is_follow || true_is_next_case || backward_true) {
            cond->neg();
            std::swap(cond->true_branch, cond->false_branch);
        }
    }

    r->test = CopyTest(cond);
    loop_tail_ = arm_ltail;
    if_follow_.push_back(follow);
    need_break_ = true;  // dexllm#138: see the no-follow path above
    tail_pos_ = branch_tail;
    Scope(r, [&] { VisitNode(cond->true_branch); });
    const bool reach = need_break_;
    need_break_ = true;
    // DAD writer.py:335-340 — emit else only when (a) follow is NOT one of
    // the branches AND (b) cond.false has not already been visited. The
    // visited check matters because visit_node(cond.true) may have walked
    // into cond.false through normal successor edges; emitting else then
    // would either duplicate code or produce an empty `} else { }`.
    const bool is_else = follow != cond->true_branch &&
                         follow != cond->false_branch;
    if (is_else && cond->false_branch &&
        (!visited_.count(cond->false_branch) ||
         IsContinue(cond->false_branch))) {
        tail_pos_ = branch_tail;
        Scope(r, [&] { VisitNode(cond->false_branch); });
    }
    if_follow_.pop_back();
    need_break_ = reach || need_break_;
    loop_tail_ = entry_ltail;
    tail_pos_ = entry_tail;  // the follow (join code) inherits the if's tail
    then_ = follow;
}

void Planner::PlanLoop(LoopBlock* loop) {
    NodeBase* follow = nullptr;
    auto fit = loop->follow.find("loop");
    if (fit != loop->follow.end()) follow = fit->second;
    // A return inside a loop body is reached mid-iteration, never in the method's
    // tail position — keep it (conservative). The follow inherits the loop's tail.
    const bool entry_tail = tail_pos_;
    tail_pos_ = false;
    // dexllm#138: the body's own chain falls off into the back edge.
    const bool entry_ltail = loop_tail_;
    const bool posttest = loop->looptype.is_posttest();
    loop_head_.push_back(posttest ? nullptr : loop);
    loop_tail_ = true;

    Region* r = cur_->Add(Region::Kind::Loop);
    r->node = loop;
    if (loop->looptype.is_pretest()) {
        r->loop = Region::LoopKind::Pretest;
        // DAD: writer.py:241-243 — if true branch is the loop exit, negate
        // the cond and swap so the body lives in true_branch.
        if (loop->true_branch != nullptr && loop->true_branch == follow) {
            loop->neg();
            std::swap(loop->true_branch, loop->false_branch);
        }
        r->test = CopyTest(loop);
    } else if (posttest) {
        r->loop = Region::LoopKind::Posttest;
        // dexllm#140 (beyond-DAD): `} while (cond)` loops while cond holds, so
        // the latch's TRUE branch must be the back edge. DAD writer.py:271
        // writes the test as-is; when its true branch is the exit (an `if-eq`
        // that leaves), negate and swap -- the pretest rule above, applied to
        // the latch.
        NegateLatchToBackEdge(loop);
        r->test = CopyTest(dynamic_cast<CondBlock*>(loop->latch));
        latch_node_.push_back(loop->latch);
    }

    loop_follow_.push_back(follow);
    jumps_.PushLoop(follow, posttest ? nullptr : loop, r);
    Scope(r, [&] {
        // DAD writer.py:262 visit_node(loop.cond) — the wrapped header node
        // (any block type), NOT only a CondBlock; a StatementBlock header here
        // carries the entire loop body.
        VisitNode(loop->looptype.is_pretest() ? loop->true_branch
                                              : loop->cond_node);
        if (loop->looptype.is_endless() && !written_latches_.count(loop->latch))
            VisitNode(loop->latch);
    });
    r->label = jumps_.Pop();
    loop_follow_.pop_back();
    if (posttest) {
        latch_node_.pop_back();
        // dexllm#138: the latch is written now, as the loop's test. An outer
        // loop can share it as its own back-edge source, and an endless outer
        // loop visits its latch after the body -- it must not write it again.
        // (Only that visit: a path reaching the latch through a handler still
        // writes it, as DAD does.)
        if (loop->latch) written_latches_.insert(loop->latch);
    }
    loop_head_.pop_back();
    loop_tail_ = entry_ltail;
    // dexllm#138: a loop completes normally unless it is endless with no exit
    // (a jump inside its body says nothing about what follows the loop).
    need_break_ = !(loop->looptype.is_endless() && follow == nullptr);
    tail_pos_ = entry_tail;
    then_ = follow;
}

void Planner::PlanSwitch(SwitchBlock* sw) {
    auto lins = sw->get_ins();
    // Conservative: a return inside a switch case is kept (break/fall-through
    // structuring makes tail position ambiguous). The follow inherits the tail.
    const bool entry_tail = tail_pos_;
    tail_pos_ = false;
    IRFormPtr tested;
    if (!lins.empty()) {
        tested = lins.back();
        lins.pop_back();
    }
    if (!lins.empty()) AddStmts(sw, std::move(lins));
    Region* r = cur_->Add(Region::Kind::Switch);
    r->node = sw;
    if (tested) r->ins.push_back(tested);
    NodeBase* follow = nullptr;
    auto sit = sw->follow.find("switch");
    if (sit != sw->follow.end()) follow = sit->second;
    switch_follow_.push_back(follow);
    // dexllm#138: a case left by `break` reaches the loop's back edge only
    // when nothing follows the switch; otherwise a back edge is `continue`.
    const bool entry_ltail = loop_tail_;
    loop_tail_ = entry_ltail && FollowEndsBody(follow);
    const size_t entry_case_depth = case_loop_depth_;
    NodeBase* default_node = sw->default_case;
    jumps_.PushSwitch(r);  // dexllm#139: a bare `break` in a case leaves the switch
    for (size_t i = 0; i < sw->cases.size(); ++i) {
        NodeBase* case_node = sw->cases[i];
        if (visited_.count(case_node)) continue;
        next_case_ = (i + 1 < sw->cases.size()) ? sw->cases[i + 1] : nullptr;
        Region::Case c;
        auto keys_it = sw->node_to_case.find(case_node);
        if (keys_it != sw->node_to_case.end()) c.keys = keys_it->second;
        // DAD writer.py:398-400 — a case block that IS the default carries the
        // `default:` label here, and the trailing default emission is skipped
        // (dexllm#113).
        if (case_node == default_node) {
            c.is_default = true;
            default_node = nullptr;
        }
        r->cases.push_back(std::move(c));
        Scope(r, [&] {
            need_break_ = true;  // dexllm#138: a case starts reachable
            case_loop_depth_ = loop_follow_.size();
            VisitNode(case_node);
            if (need_break_) AddCaseBreak();
            else need_break_ = true;
        });
    }
    if (default_node && default_node != follow) {
        r->cases.push_back({{}, true});
        Scope(r, [&] { VisitNode(default_node); });
    }
    jumps_.Pop();
    switch_follow_.pop_back();
    case_loop_depth_ = entry_case_depth;
    loop_tail_ = entry_ltail;
    tail_pos_ = entry_tail;
    then_ = follow;
}

void Planner::PlanTry(TryBlock* tb) {
    // Conservative: returns inside try/catch bodies are kept (a return in a try
    // followed by a catch, or in a catch, is genuinely early). The try's follow
    // inherits the tail.
    const bool entry_tail = tail_pos_;
    tail_pos_ = false;
    // dexllm#138: falling off a try or catch body reaches the loop's back
    // edge only when nothing follows the try; otherwise one is `continue`.
    const bool entry_ltail = loop_tail_;
    loop_tail_ = entry_ltail && FollowEndsBody(tb->try_follow);
    // Beyond-DAD (dexllm#122): a local the try body defines and code outside it
    // reads is declared BEFORE the try -- Java scopes it to the block.
    std::vector<NodeBase*> bodies{tb->try_start};
    for (NodeBase* c : tb->catch_nodes)
        if (auto* cb = dynamic_cast<CatchBlock*>(c)) bodies.push_back(cb->catch_start);
    auto stop = [&](NodeBase* n) {
        if (visited_.count(n) || n == tb->try_follow || n == next_case_) return true;
        for (auto* st : {&loop_follow_, &if_follow_, &switch_follow_, &try_follow_, &latch_node_})
            for (NodeBase* f : *st) if (f && f == n) return true;
        return false;
    };
    for (Variable* v : ScopeEscapingDefs(*graph_, *ScopeIndexFor(), bodies, stop))
        AddDecl(v);

    Region* r = cur_->Add(Region::Kind::Try);
    r->node = tb;
    try_follow_.push_back(tb->try_follow);
    need_break_ = true;  // dexllm#138: reachable after the try if any body is
    Scope(r, [&] { VisitNode(tb->try_start); });
    bool reach = need_break_;
    for (NodeBase* catch_n : tb->catch_nodes) {
        auto* catch_block = dynamic_cast<CatchBlock*>(catch_n);
        if (!catch_block) continue;
        r->catches.push_back(catch_block);
        need_break_ = true;
        Scope(r, [&] { VisitNode(catch_block->catch_start); });
        reach = reach || need_break_;
    }
    try_follow_.pop_back();
    need_break_ = reach;
    loop_tail_ = entry_ltail;
    tail_pos_ = entry_tail;
    then_ = tb->try_follow;
}

// See Prune.
class Pruner {
public:
    Pruner(bool initializer, bool code) : initializer_(initializer), code_(code) {}
    std::vector<std::unique_ptr<Region>> Run(Region& root) {
        Completes(root);
        Unlabel(root);
        return std::move(dead_);
    }

private:
    // Whether `r` can complete normally.
    bool Completes(Region& r) {
        switch (r.kind) {
            case Region::Kind::Seq: {
                bool alive = true;
                for (size_t i = 0; i < r.kids.size();) {
                    if (!alive && (code_ || r.kids[i]->kind == Region::Kind::Jump)) {
                        dead_.push_back(std::move(r.kids[i]));
                        r.kids.erase(r.kids.begin() + static_cast<long>(i));
                        continue;
                    }
                    alive = Completes(*r.kids[i]) && alive;
                    ++i;
                }
                return alive;
            }
            case Region::Kind::Decl:
                return true;
            case Region::Kind::Stmts:
                if (dynamic_cast<ReturnBlock*>(r.node)) return initializer_ && r.tail;
                return !dynamic_cast<ThrowBlock*>(r.node);
            case Region::Kind::If: {
                const bool first = Completes(*r.kids[0]);
                if (r.same_target) return first;
                return r.kids.size() < 2 || Completes(*r.kids[1]) || first;
            }
            case Region::Kind::Loop: {
                const bool again = Completes(*r.kids[0]) || restarted_.count(&r);
                if (r.loop == Region::LoopKind::Pretest) return true;
                // `do { ... return; } while (c)`: nothing comes to the test.
                if (code_ && !again && r.loop == Region::LoopKind::Posttest)
                    r.loop = Region::LoopKind::Endless;
                return left_.count(&r) || (r.loop == Region::LoopKind::Posttest && again);
            }
            case Region::Kind::Block:
                return Completes(*r.kids[0]) || left_.count(&r);
            case Region::Kind::Switch: {
                bool last = true, has_default = false;
                for (size_t i = 0; i < r.kids.size(); ++i) {
                    last = Completes(*r.kids[i]);
                    has_default = has_default || r.cases[i].is_default;
                }
                return last || !has_default || left_.count(&r);
            }
            case Region::Kind::Try: {
                bool any = false;
                for (auto& k : r.kids) any = Completes(*k) || any;
                return any;
            }
            case Region::Kind::Jump:
                (r.is_continue ? restarted_ : left_).insert(r.target);
                if (r.text.find(' ') != std::string::npos) named_.insert(r.target);
                return false;
        }
        return true;
    }
    // A label only a dropped jump named.
    void Unlabel(Region& r) {
        if (r.kind != Region::Kind::Block && !named_.count(&r)) r.label.clear();
        for (auto& k : r.kids) Unlabel(*k);
    }

    const bool initializer_, code_;
    std::unordered_set<const Region*> left_, restarted_, named_;
    std::vector<std::unique_ptr<Region>> dead_;
};

// A handler DAD's walk wrote outside a clause still starts with its
// move-exception, which is no statement: what it sets is only declared.
void DeclareCaught(Region& r) {
    for (auto& kid : r.kids) {
        if (kid->kind == Region::Kind::Stmts && !kid->ins.empty())
            if (auto* m = dynamic_cast<const MoveExceptionExpression*>(kid->ins[0].get())) {
                auto seq = std::make_unique<Region>(Region::Kind::Seq);
                seq->Add(Region::Kind::Decl)->var = Operand(*m);
                kid->ins.erase(kid->ins.begin());
                seq->kids.push_back(std::move(kid));
                kid = std::move(seq);
                continue;
            }
        DeclareCaught(*kid);
    }
}

}  // namespace

std::vector<std::unique_ptr<Region>> Prune(Region& root, bool initializer, bool code) {
    return Pruner(initializer, code).Run(root);
}

std::unique_ptr<Region> PlanRegions(const Graph& graph) {
    if (!graph.flow) return Planner(graph).Run();
    std::unique_ptr<Region> plan;
    std::exception_ptr failed;
    try {
        plan = Planner(graph).Run();
    } catch (const std::runtime_error&) {
        failed = std::current_exception();
    }
    if (!plan || !CheckRegions(*graph.flow, *plan).empty() || !CheckScopes(*plan).empty()) {
        auto other = Restructure(*graph.flow);
        if (other && CheckRegions(*graph.flow, *other).empty()) return other;
        if (!plan) std::rethrow_exception(failed);
        plan->matches = CheckRegions(*graph.flow, *plan).empty();
        DeclareCaught(*plan);
    }
    Prune(*plan, graph.flow->initializer, plan->matches);
    return plan;
}

}  // namespace dexkit::dad
