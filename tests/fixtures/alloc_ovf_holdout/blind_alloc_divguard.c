#include <stdint.h>
#include <stdlib.h>
struct rec { unsigned char bytes[24]; };
int eval_alloc_divguard(size_t n) {
    if (n > SIZE_MAX / sizeof(struct rec)) return -1;
    void *p = malloc(n * sizeof(struct rec));
    if (!p) return -1;
    free(p);
    return 0;
}
