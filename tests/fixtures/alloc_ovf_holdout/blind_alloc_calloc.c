#include <stdint.h>
#include <stdlib.h>
struct rec { unsigned char bytes[24]; };
int eval_alloc_calloc(size_t n) {
    void *p = calloc(n, sizeof(struct rec));
    if (!p) return -1;
    free(p);
    return 0;
}
