#include <memory>
#include <utility>
struct Obj_blind_pos_branch { int v; };
static void take_blind_pos_branch(std::unique_ptr<Obj_blind_pos_branch> x) { (void)x; }
int eval_pos_branch(int flag) {
    auto p = std::make_unique<Obj_blind_pos_branch>(Obj_blind_pos_branch{1});
    if (flag) { take_blind_pos_branch(std::move(p)); } if (p) { return p->v; } return -1;
}
