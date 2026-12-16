#include <memory>
#include <utility>
struct Obj_blind_rebind_raw { int v; };
int eval_rebind_raw(int flag) {
    auto owner = std::make_unique<Obj_blind_rebind_raw>(Obj_blind_rebind_raw{1});
    auto *raw = owner.get();
    if (flag) { owner.reset(new Obj_blind_rebind_raw{2}); raw = owner.get(); }
    return raw->v;
}
