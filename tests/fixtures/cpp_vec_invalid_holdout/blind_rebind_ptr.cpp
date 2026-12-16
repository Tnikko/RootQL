#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_rebind_ptr(int flag) {
  std::vector<int> v = {1, 2};
  int *p = v.data();
  if (flag) { v.push_back(3); p = v.data(); }
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_rebind_ptr(flag); std::printf("VR_RET=%d\n", value); return 0; }
