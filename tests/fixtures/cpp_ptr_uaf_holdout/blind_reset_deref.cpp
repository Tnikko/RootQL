#include <memory>
#include <utility>
struct Obj_blind_reset_deref { int v; };
int eval_reset_deref(int flag) {
    auto owner = std::make_unique<Obj_blind_reset_deref>(Obj_blind_reset_deref{1});
    auto *raw = owner.get();
    owner.reset();
    return raw->v;
}
