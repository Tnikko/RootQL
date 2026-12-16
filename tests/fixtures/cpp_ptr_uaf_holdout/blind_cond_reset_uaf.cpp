#include <memory>
#include <utility>
struct Obj_blind_cond_reset_uaf { int v; };
int eval_cond_reset_uaf(int flag) {
    auto owner = std::make_unique<Obj_blind_cond_reset_uaf>(Obj_blind_cond_reset_uaf{1});
    auto *raw = owner.get();
    if (flag > 0) { owner.reset(); }
    return raw->v;
}
