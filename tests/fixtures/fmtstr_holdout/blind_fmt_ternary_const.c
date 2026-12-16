#include <stdio.h>
#include <string.h>
#include <stddef.h>
int eval_fmt_ternary_const(int flag, int val) {
    char buf[64]; const char *fmt=flag ? "a=%d" : "b=%d"; return snprintf(buf,sizeof(buf),fmt,val);
}
