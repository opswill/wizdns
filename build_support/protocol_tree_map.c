/* Native protocol map nodes live exactly as long as their indexed entries. */
#include <assert.h>

#define JOIN_(a, b) a##b
#define JOIN(a, b) JOIN_(a, b)
#define API(name) JOIN(MAP, name)

typedef struct MAP_NODE Node;
struct MAP_NODE {
  Node *left, *right;
  MAP_KEY key;
  void *data;
  int height;
};

static int height(const Node *node) { return node ? node->height : 0; }
static void update(Node *node) {
  int left = height(node->left), right = height(node->right);
  node->height = 1 + (left > right ? left : right);
}
static Node *rotate_left(Node *node) {
  Node *root = node->right;
  node->right = root->left;
  root->left = node;
  update(node);
  update(root);
  return root;
}
static Node *rotate_right(Node *node) {
  Node *root = node->left;
  node->left = root->right;
  root->right = node;
  update(node);
  update(root);
  return root;
}
static Node *balance(Node *node) {
  int delta;
  update(node);
  delta = height(node->left) - height(node->right);
  if (delta > 1) {
    if (height(node->left->left) < height(node->left->right))
      node->left = rotate_left(node->left);
    return rotate_right(node);
  }
  if (delta < -1) {
    if (height(node->right->right) < height(node->right->left))
      node->right = rotate_right(node->right);
    return rotate_left(node);
  }
  return node;
}
static Node *insert(MAP *map, Node *node, MAP_KEY key, void *data, int *rv) {
  if (!node) {
    node = MEM_MALLOC(map->mem, sizeof(*node));
    if (!node) {
      *rv = ERR_NOMEM;
      return NULL;
    }
    *node = (Node){.key = key, .data = data, .height = 1};
    return node;
  }
  if (key < node->key)
    node->left = insert(map, node->left, key, data, rv);
  else if (key > node->key)
    node->right = insert(map, node->right, key, data, rv);
  else {
    *rv = ERR_INVALID;
    return node;
  }
  return *rv ? node : balance(node);
}
static Node *remove_node(MAP *map, Node *node, MAP_KEY key, int *rv) {
  if (!node) {
    *rv = ERR_INVALID;
    return NULL;
  }
  if (key < node->key)
    node->left = remove_node(map, node->left, key, rv);
  else if (key > node->key)
    node->right = remove_node(map, node->right, key, rv);
  else {
    Node *next;
    if (!node->left || !node->right) {
      next = node->left ? node->left : node->right;
      MEM_FREE(map->mem, node);
      return next;
    }
    next = node->right;
    while (next->left) next = next->left;
    node->key = next->key;
    node->data = next->data;
    node->right = remove_node(map, node->right, next->key, rv);
  }
  return *rv ? node : balance(node);
}
static void clear_nodes(MAP *map, Node *node) {
  if (!node) return;
  clear_nodes(map, node->left);
  clear_nodes(map, node->right);
  MEM_FREE(map->mem, node);
}
static int each_node(const Node *node, int (*func)(void *, void *), void *ptr) {
  int rv;
  if (!node) return 0;
  rv = each_node(node->left, func, ptr);
  if (rv) return rv;
  rv = func(node->data, ptr);
  return rv ? rv : each_node(node->right, func, ptr);
}
void API(_init)(MAP *map, uint64_t seed, QUAL MAP_MEM *mem) {
  (void)seed;
  *map = (MAP){.mem = mem};
}
void API(_clear)(MAP *map) {
  clear_nodes(map, map->root);
  map->root = NULL;
  map->size = 0;
}
void API(_free)(MAP *map) {
  if (map) API(_clear)(map);
}
int API(_insert)(MAP *map, MAP_KEY key, void *data) {
  int rv = 0;
  assert(data);
  map->root = insert(map, map->root, key, data, &rv);
  if (!rv) ++map->size;
  return rv;
}
void *API(_find)(const MAP *map, MAP_KEY key) {
  Node *node = map->root;
  while (node) {
    if (key == node->key) return node->data;
    node = key < node->key ? node->left : node->right;
  }
  return NULL;
}
int API(_remove)(MAP *map, MAP_KEY key) {
  int rv = 0;
  map->root = remove_node(map, map->root, key, &rv);
  if (!rv) --map->size;
  return rv;
}
size_t API(_size)(const MAP *map) { return map->size; }
int API(_each)(const MAP *map, int (*func)(void *, void *), void *ptr) {
  return each_node(map->root, func, ptr);
}
