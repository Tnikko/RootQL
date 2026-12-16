#include <string>
#include <string_view>
#include <cstdio>
#include <cstdlib>
static std::string make_str() { return std::string(64, 'q'); }
int eval_temp_cstr_pointer(int flag) {
  std::string safe(48, 'a');
  const char *p = safe.c_str();
  if (flag) { p = make_str().c_str(); }
  return (unsigned char)p[0];
}
int main(int argc, char **argv) { int flag = argc > 1 ? std::atoi(argv[1]) : 0; int value = eval_temp_cstr_pointer(flag); std::printf("VR_RET=%d\n", value); return 0; }
