#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_addr_reserve(int flag) {
  std::vector<int> v = {1, 2};
  int *p = &v[0];
  if (flag) { v.reserve(16); }
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_addr_reserve(flag); std::printf("VR_RET=%d\n", value); return 0; }
