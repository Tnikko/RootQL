#include <memory>
#include <utility>
struct Obj_blind_reinit_reset { int v; };
static void take_blind_reinit_reset(std::unique_ptr<Obj_blind_reinit_reset> x) { (void)x; }
int eval_reinit_reset(int flag) {
    auto p = std::make_unique<Obj_blind_reinit_reset>(Obj_blind_reinit_reset{1});
    if (flag) { take_blind_reinit_reset(std::move(p)); p.reset(new Obj_blind_reinit_reset{2}); } return p->v;
}
