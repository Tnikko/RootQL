#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_data_push(int flag) {
  std::vector<int> v = {1, 2};
  int *p = v.data();
  if (flag) { v.push_back(3); }
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_data_push(flag); std::printf("VR_RET=%d\n", value); return 0; }
