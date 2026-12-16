#include <stdio.h>
#include <string.h>
#include <stddef.h>
int eval_fmt_guard(const char *msg) {
    char buf[64]; if (strchr(msg,'%')) { return -1; } return snprintf(buf,sizeof(buf),msg);
}
