#include <stdint.h>
#include <stdlib.h>
struct rec { unsigned char bytes[24]; };
int eval_alloc_builtin(size_t n) {
    size_t bytes = 0;
    if (__builtin_mul_overflow(n, sizeof(struct rec), &bytes)) return -1;
    void *p = malloc(bytes);
    if (!p) return -1;
    free(p);
    return 0;
}
