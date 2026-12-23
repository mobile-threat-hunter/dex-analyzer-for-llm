// jump_scopes.h — labeled break / continue (dexllm#139, dexllm#141)
//
// Beyond-DAD. DAD's Java has no labeled jump: a `break` always names the
// innermost loop, and a back edge is written as `continue` only to the
// innermost loop (dexllm#138). Two jumps cannot be written that way:
//
//   * a loop exit from inside a `switch` nested in the loop -- a bare `break`
//     there leaves only the switch (dexllm#139);
//   * a back edge to an OUTER loop's header -- a bare `continue` restarts the
//     innermost loop (dexllm#141).
//
// A label is `loopN`, numbered in the order the walk (region.cpp) first needs
// one; a loop nothing jumps to by label carries none.
#pragma once

#include <string>
#include <vector>

#include "node.h"

namespace dexkit::dad {

struct Region;

class JumpScopes {
public:
    // The jump to write, and the loop or switch it leaves or restarts.
    struct Jump {
        std::string text;
        const Region* target = nullptr;
        bool is_continue = false;
    };
    // A loop body: `follow` is its exit, `head` the node a back edge reaches as
    // `continue` (nullptr for a do-while, whose back edge is its latch).
    void PushLoop(NodeBase* follow, NodeBase* head, const Region* region) {
        frames_.push_back({true, follow, head, region, -1});
    }
    // A switch's cases: a bare `break` inside leaves the switch.
    void PushSwitch(const Region* region) {
        frames_.push_back({false, nullptr, nullptr, region, -1});
    }
    // Pops a frame; returns its label ("" when nothing jumped to it by label).
    std::string Pop() {
        const int l = frames_.back().label;
        frames_.pop_back();
        return l < 0 ? std::string() : Name(l);
    }

    // The statement leaving the innermost loop (its exit is `follow`): a bare
    // `break` unless a switch sits between, which a bare one would leave.
    Jump Break(NodeBase* follow) {
        const int i = InnermostLoop();
        if (i < 0 || frames_[i].follow != follow ||
            i == static_cast<int>(frames_.size()) - 1)
            return LeaveInnermost();
        return {"break " + Label(i), frames_[i].region, false};
    }

    // A bare `break` out of the innermost loop or switch.
    Jump LeaveInnermost() const {
        return {"break", frames_.empty() ? nullptr : frames_.back().region, false};
    }

    // True when `node` is the header of a loop OUTSIDE the innermost one.
    bool IsOuterHead(NodeBase* node) const { return OuterLoopWithHead(node) >= 0; }

    // The statement for a back edge to the header `head` of an enclosing loop:
    // a bare `continue` for the innermost loop (a switch does not capture it).
    Jump Continue(NodeBase* head) {
        const int i = OuterLoopWithHead(head);
        if (i >= 0) return {"continue " + Label(i), frames_[i].region, true};
        return {"continue", frames_[InnermostLoop()].region, true};
    }

private:
    struct Frame {
        bool loop;
        NodeBase* follow;
        NodeBase* head;
        const Region* region;
        int label;
    };
    static std::string Name(int n) { return "loop" + std::to_string(n); }
    std::string Label(int i) {
        if (frames_[i].label < 0) frames_[i].label = next_label_++;
        return Name(frames_[i].label);
    }
    int InnermostLoop() const {
        for (int i = static_cast<int>(frames_.size()) - 1; i >= 0; --i)
            if (frames_[i].loop) return i;
        return -1;
    }
    int OuterLoopWithHead(NodeBase* node) const {
        if (!node) return -1;
        const int inner = InnermostLoop();
        for (int i = inner - 1; i >= 0; --i)
            if (frames_[i].loop && frames_[i].head == node) return i;
        return -1;
    }
    std::vector<Frame> frames_;
    int next_label_ = 0;
};

}  // namespace dexkit::dad
