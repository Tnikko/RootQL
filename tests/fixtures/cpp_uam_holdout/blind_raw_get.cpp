#include <memory>
#include <utility>
struct Obj_blind_raw_get { int v; };
static void take_blind_raw_get(std::unique_ptr<Obj_blind_raw_get> x) { (void)x; }
int eval_raw_get(int flag) {
    auto p = std::make_unique<Obj_blind_raw_get>(Obj_blind_raw_get{1});
    take_blind_raw_get(std::move(p)); auto *r = p.get(); return r->v;
}
