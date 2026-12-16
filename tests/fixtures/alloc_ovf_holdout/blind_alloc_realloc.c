#include <stdint.h>
#include <stdlib.h>
int eval_alloc_realloc(void *buf, size_t n) {
    void *p = realloc(buf, n * 24);
    if (!p) return -1;
    free(p);
    return 0;
}
