#include <memory>
#include <utility>
struct Obj_blind_by_value_deref { int v; };
static void take_blind_by_value_deref(std::unique_ptr<Obj_blind_by_value_deref> x) { (void)x; }
int eval_by_value_deref(int flag) {
    auto p = std::make_unique<Obj_blind_by_value_deref>(Obj_blind_by_value_deref{1});
    take_blind_by_value_deref(std::move(p)); return (*p).v;
}
