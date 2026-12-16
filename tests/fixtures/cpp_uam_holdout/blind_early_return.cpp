#include <memory>
#include <utility>
struct Obj_blind_early_return { int v; };
static void take_blind_early_return(std::unique_ptr<Obj_blind_early_return> x) { (void)x; }
int eval_early_return(int flag) {
    auto p = std::make_unique<Obj_blind_early_return>(Obj_blind_early_return{1});
    if (flag) { take_blind_early_return(std::move(p)); } if (!p) { return -1; } return p->v;
}
