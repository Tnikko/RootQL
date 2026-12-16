#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
int eval_uninit_guard(int flag) {
    struct rec obj={7}; struct rec *p; if(flag){p=&obj;}else{return -1;} return p->v;
}
