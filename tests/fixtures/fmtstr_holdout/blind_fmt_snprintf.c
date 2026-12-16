#include <stdio.h>
#include <string.h>
#include <stddef.h>
int eval_fmt_snprintf(const char *msg) {
    char buf[64]; return snprintf(buf,sizeof(buf),msg);
}
