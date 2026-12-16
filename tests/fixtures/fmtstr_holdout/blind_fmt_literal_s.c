#include <stdio.h>
#include <string.h>
#include <stddef.h>
int eval_fmt_literal_s(const char *msg) {
    char buf[64]; return snprintf(buf,sizeof(buf),"%s",msg);
}
