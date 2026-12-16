#include <string>
#include <string_view>
#include <cstdio>
#include <cstdlib>
static std::string make_str() { return std::string(64, 'q'); }
int eval_temp_return_string_view(int flag) {
  std::string safe(48, 'a');
  std::string_view view = safe;
  if (flag) { view = make_str(); }
  return (unsigned char)view[0];
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_temp_return_string_view(flag); std::printf("VR_RET=%d\n", value); return 0; }
