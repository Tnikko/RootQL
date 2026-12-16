#include <memory>
#include <utility>
struct Obj_blind_release_guard { int v; };
int eval_release_guard(int flag) {
    auto owner = std::make_unique<Obj_blind_release_guard>(Obj_blind_release_guard{1});
    auto *raw = owner.get();
    auto *owned = owner.release();
    int v = raw->v;
    delete owned;
    return v;
}
