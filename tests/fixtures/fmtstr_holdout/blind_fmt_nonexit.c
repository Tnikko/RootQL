#include <stdio.h>
#include <string.h>
#include <stddef.h>
int eval_fmt_nonexit(const char *msg) {
    char buf[64]; int warn=0; if (strchr(msg,'%')) { warn=1; } return snprintf(buf,sizeof(buf),msg)+warn;
}
