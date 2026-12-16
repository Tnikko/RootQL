#include <vector>
#include <cstdio>
#include <cstdlib>
int eval_post_capture(int flag) {
  std::vector<int> v = {1, 2};
  if (flag) { v.push_back(3); }
  int *p = v.data();
  return *p;
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_post_capture(flag); std::printf("VR_RET=%d\n", value); return 0; }
