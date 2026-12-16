#include <memory>
#include <utility>
struct Obj_blind_by_value_move_uaf { int v; };
static void take_blind_by_value_move_uaf(std::unique_ptr<Obj_blind_by_value_move_uaf> x) { (void)x; }
int eval_by_value_move_uaf(int flag) {
    auto owner = std::make_unique<Obj_blind_by_value_move_uaf>(Obj_blind_by_value_move_uaf{1});
    auto *raw = owner.get();
    take_blind_by_value_move_uaf(std::move(owner));
    return raw->v;
}
