#include <memory>
#include <utility>
struct Obj_blind_cond_move { int v; };
static void take_blind_cond_move(std::unique_ptr<Obj_blind_cond_move> x) { (void)x; }
int eval_cond_move(int flag) {
    auto p = std::make_unique<Obj_blind_cond_move>(Obj_blind_cond_move{1});
    if (flag) { take_blind_cond_move(std::move(p)); } return p->v;
}
