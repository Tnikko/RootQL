#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_cond_mutate(int flag) {
  std::vector<int> v = {1, 2};
  int *p = v.data();
  if (flag) { v.resize(16, 3); }
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_cond_mutate(flag); std::printf("VR_RET=%d\n", value); return 0; }
