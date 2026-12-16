#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_exclusive_else(int flag) {
  std::vector<int> v = {1, 2};
  int *p = v.data();
  if (flag) { v.push_back(3); return -1; }
  else { return *p; }
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_exclusive_else(flag); std::printf("VR_RET=%d\n", value); return 0; }
