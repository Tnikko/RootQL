#include <memory>
#include <utility>
struct Obj_blind_reassign_deref { int v; };
int eval_reassign_deref(int flag) {
    auto owner = std::make_unique<Obj_blind_reassign_deref>(Obj_blind_reassign_deref{1});
    auto *raw = owner.get();
    owner = std::make_unique<Obj_blind_reassign_deref>(Obj_blind_reassign_deref{2});
    return raw->v;
}
