#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
int eval_uninit_deref(int flag) {
    struct rec obj={7}; struct rec *p; if(flag){p=&obj;} return p->v;
}
