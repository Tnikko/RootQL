#include <memory>
#include <utility>
struct Obj_blind_early_return { int v; };
int eval_early_return(int flag) {
    auto owner = std::make_unique<Obj_blind_early_return>(Obj_blind_early_return{1});
    auto *raw = owner.get();
    if (flag) { owner.reset(); return -1; }
    return raw->v;
}
