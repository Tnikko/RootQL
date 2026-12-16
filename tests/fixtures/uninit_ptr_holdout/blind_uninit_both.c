#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
int eval_uninit_both(int flag) {
    struct rec a={7},b={9}; struct rec *p; if(flag){p=&a;}else{p=&b;} return p->v;
}
