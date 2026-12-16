#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
int eval_uninit_nonexit(int flag) {
    struct rec obj={7}; struct rec *p; int warn=0; if(flag){p=&obj;}else{warn=1;} return p->v+warn;
}
