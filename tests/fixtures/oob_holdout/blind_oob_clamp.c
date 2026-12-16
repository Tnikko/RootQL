#include <stddef.h>
#include <string.h>
int eval_oob_clamp(const char *src, size_t n) {
    char dst[16] = {0};
    if (n > sizeof(dst)) { n = sizeof(dst); }
    memcpy(dst, src, n);
    return (int)dst[0];
}
