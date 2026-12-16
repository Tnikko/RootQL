#include <stdlib.h>
struct node { int val; };
static struct node *mk_node(void) {
    struct node *n = malloc(sizeof(struct node));
    if (n) { n->val = 7; }
    return n;
}
int eval_df_nullreset(int drop) {
    struct node *n = mk_node();
    if (!n) { return -1; }
    if (drop) { free(n); n = NULL; }
    free(n);
    return 0;
}
