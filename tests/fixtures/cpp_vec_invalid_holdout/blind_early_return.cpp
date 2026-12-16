#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_early_return(int flag) {
  std::vector<int> v = {1, 2};
  int *p = v.data();
  if (flag) { v.push_back(3); return -1; }
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_early_return(flag); std::printf("VR_RET=%d\n", value); return 0; }
