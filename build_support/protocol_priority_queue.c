/* Stable protocol entries own the binary heap links and retain their indices. */
#include <assert.h>

#define JOIN_(a, b) a##b
#define JOIN(a, b) JOIN_(a, b)
#define API(name) JOIN(PQ, name)

static ENTRY *entry_at(const PQ *pq, size_t index) {
  size_t path = index + 1, bit = 1;
  ENTRY *entry = pq->root;
  while (bit <= path / 2) bit *= 2;
  for (bit /= 2; bit; bit /= 2)
    entry = path & bit ? entry->right : entry->left;
  return entry;
}

static void replace_child(PQ *pq, ENTRY *old, ENTRY *entry) {
  if (!old->parent) pq->root = entry;
  else if (old->parent->left == old) old->parent->left = entry;
  else old->parent->right = entry;
}

static void swap_parent(PQ *pq, ENTRY *entry) {
  ENTRY *parent = entry->parent, *grand = parent->parent;
  ENTRY *left = entry->left, *right = entry->right;
  ENTRY *sibling;
  size_t index = entry->index;
  int is_left = parent->left == entry;
  sibling = is_left ? parent->right : parent->left;
  replace_child(pq, parent, entry);
  entry->parent = grand;
  entry->left = is_left ? parent : sibling;
  entry->right = is_left ? sibling : parent;
  if (sibling) sibling->parent = entry;
  parent->parent = entry;
  parent->left = left;
  parent->right = right;
  if (left) left->parent = parent;
  if (right) right->parent = parent;
  entry->index = parent->index;
  parent->index = index;
}

static void bubble_up(PQ *pq, ENTRY *entry) {
  while (entry->parent && pq->less(entry, entry->parent))
    swap_parent(pq, entry);
}

static void bubble_down(PQ *pq, ENTRY *entry) {
  for (;;) {
    ENTRY *first = entry;
    if (entry->left && pq->less(entry->left, first)) first = entry->left;
    if (entry->right && pq->less(entry->right, first)) first = entry->right;
    if (first == entry) return;
    swap_parent(pq, first);
  }
}

void API(_init)(PQ *pq, LESS less, QUAL MEM *mem) {
  (void)mem;
  *pq = (PQ){.less = less};
}

void API(_free)(PQ *pq) {
  /* Teardown may already have destroyed entries; never walk their links. */
  if (pq) {
    pq->root = NULL;
    pq->length = 0;
  }
}

int API(_push)(PQ *pq, ENTRY *entry) {
  ENTRY *parent = pq->length ? entry_at(pq, (pq->length - 1) / 2) : NULL;
  entry->index = pq->length;
  entry->parent = parent;
  entry->left = entry->right = NULL;
  if (!parent) pq->root = entry;
  else if (pq->length & 1) parent->left = entry;
  else parent->right = entry;
  ++pq->length;
  bubble_up(pq, entry);
  return 0;
}

void API(_sift_up)(PQ *pq, ENTRY *entry) {
  assert(pq->length && entry_at(pq, entry->index) == entry);
  bubble_up(pq, entry);
}

void API(_sift_down)(PQ *pq, ENTRY *entry) {
  assert(pq->length && entry_at(pq, entry->index) == entry);
  bubble_down(pq, entry);
}

ENTRY *API(_top)(const PQ *pq) { return pq->root; }

void API(_remove)(PQ *pq, ENTRY *entry) {
  ENTRY *last;
  assert(pq->length && entry_at(pq, entry->index) == entry);
  last = entry_at(pq, pq->length - 1);
  replace_child(pq, last, NULL);
  --pq->length;
  if (entry != last) {
    last->parent = entry->parent;
    last->left = entry->left;
    last->right = entry->right;
    last->index = entry->index;
    replace_child(pq, entry, last);
    if (last->left) last->left->parent = last;
    if (last->right) last->right->parent = last;
    if (last->parent && pq->less(last, last->parent)) bubble_up(pq, last);
    else bubble_down(pq, last);
  }
  entry->parent = entry->left = entry->right = NULL;
}

void API(_pop)(PQ *pq) {
  if (pq->root) API(_remove)(pq, pq->root);
}
int API(_empty)(const PQ *pq) { return pq->length == 0; }
size_t API(_size)(const PQ *pq) { return pq->length; }

#if HAS_CLEAR
void API(_clear)(PQ *pq) {
  pq->root = NULL;
  pq->length = 0;
}
#endif
