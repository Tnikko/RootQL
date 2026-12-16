#include <memory>
#include <utility>
struct Obj_blind_excl_else { int v; };
static void take_blind_excl_else(std::unique_ptr<Obj_blind_excl_else> x) { (void)x; }
int eval_excl_else(int flag) {
    auto p = std::make_unique<Obj_blind_excl_else>(Obj_blind_excl_else{1});
    if (flag) { take_blind_excl_else(std::move(p)); return 0; } else { return p->v; }
}
