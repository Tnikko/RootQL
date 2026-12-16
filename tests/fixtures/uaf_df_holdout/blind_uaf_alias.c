#include <stdlib.h>
struct node { int val; };
static struct node *mk_node(void) {
    struct node *n = malloc(sizeof(struct node));
    if (n) { n->val = 7; }
    return n;
}
int eval_uaf_alias(void) {
    struct node *n = mk_node();
    if (!n) { return -1; }
    struct node *a = n;
    free(n);
    return a->val;
}
