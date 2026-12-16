#include <string>
#include <string_view>
#include <cstdio>
#include <cstdlib>
static std::string make_str() { return std::string(64, 'q'); }
int eval_rebind_view(int flag) {
  std::string buf(48, 'a');
  std::string_view view = buf;
  if (flag) { buf.append(64, 'b'); view = buf; }
  return (unsigned char)view[0];
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_rebind_view(flag); std::printf("VR_RET=%d\n", value); return 0; }
