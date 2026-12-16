#include <string>
#include <string_view>
#include <cstdio>
#include <cstdlib>
static std::string make_str() { return std::string(64, 'q'); }
int eval_cond_reassign(int flag) {
  std::string buf(48, 'a');
  std::string_view view = buf;
  if (flag) { buf = std::string(128, 'b'); }
  return (unsigned char)view[0];
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_cond_reassign(flag); std::printf("VR_RET=%d\n", value); return 0; }
