#include <string>
#include <string_view>
#include <cstdio>
#include <cstdlib>
static std::string make_str() { return std::string(64, 'q'); }
int eval_owning_local(int flag) {
  std::string owned(48, 'b');
  if (flag) { owned = make_str(); }
  std::string_view view = owned;
  return (unsigned char)view[0];
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_owning_local(flag); std::printf("VR_RET=%d\n", value); return 0; }
