#include <stdint.h>
#include <stdlib.h>
int eval_alloc_add(size_t len) {
    void *p = malloc(len + 32);
    if (!p) return -1;
    free(p);
    return 0;
}
