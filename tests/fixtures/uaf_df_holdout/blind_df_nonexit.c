#include <stdlib.h>
struct node { int val; };
static struct node *mk_node(void) {
    struct node *n = malloc(sizeof(struct node));
    if (n) { n->val = 7; }
    return n;
}
int eval_df_nonexit(int drop) {
    struct node *n = mk_node();
    if (!n) { return -1; }
    if (drop) { free(n); }
    free(n);
    return 0;
}
