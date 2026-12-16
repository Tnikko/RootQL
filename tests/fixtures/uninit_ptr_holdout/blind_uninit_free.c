#include <stddef.h>
#include <stdlib.h>
struct rec { int v; };
int eval_uninit_free(int flag) {
    int *p; if(flag){p=malloc(sizeof(int)); if(!p)return -1; *p=1;} free(p); return 0;
}
