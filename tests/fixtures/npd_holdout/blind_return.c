#include <stddef.h>
struct rec { int value; };
struct rec *fetch_rec(int fail) {
  static struct rec item = {7};
  if (fail) return NULL;
  return &item;
}
int eval_return(int fail) {
  struct rec *p = fetch_rec(fail);
  if (!p) { return -1; }
  return p->value;
}
