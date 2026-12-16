#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
extern int fetch_rec(struct rec **out);
int eval_uninit_outparam(void) {
    struct rec *p; if(fetch_rec(&p)!=0){return -1;} return p->v;
}
