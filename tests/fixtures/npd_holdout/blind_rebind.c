#include <stddef.h>
struct rec { int value; };
struct rec *fetch_rec(int fail) {
  static struct rec item = {7};
  if (fail) return NULL;
  return &item;
}
int eval_rebind(int fail) {
  struct rec *p = fetch_rec(fail);
  struct rec fallback = {9};
  if (!p) { p = &fallback; }
  return p->value;
}
