#include <memory>
#include <utility>
struct Obj_blind_excl_else { int v; };
int eval_excl_else(int flag) {
    auto owner = std::make_unique<Obj_blind_excl_else>(Obj_blind_excl_else{1});
    auto *raw = owner.get();
    if (flag) { owner.reset(); return -1; }
    else { return raw->v; }
}
