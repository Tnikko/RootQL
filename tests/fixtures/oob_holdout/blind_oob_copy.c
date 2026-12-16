#include <stddef.h>
#include <string.h>
int eval_oob_copy(const char *src, size_t n) {
    char dst[16] = {0};
    memcpy(dst, src, n);
    return (int)dst[0];
}
