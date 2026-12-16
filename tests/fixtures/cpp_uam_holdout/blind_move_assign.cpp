#include <memory>
#include <utility>
struct Obj_blind_move_assign { int v; };
static void take_blind_move_assign(std::unique_ptr<Obj_blind_move_assign> x) { (void)x; }
int eval_move_assign(int flag) {
    auto p = std::make_unique<Obj_blind_move_assign>(Obj_blind_move_assign{1});
    auto q = std::move(p); return p->v;
}
