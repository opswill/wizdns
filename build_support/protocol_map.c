/* Native protocol maps reuse KSL blocks released under NOMEMPOOL. */
#include <assert.h>

#define JOIN_(a, b) a##b
#define JOIN(a, b) JOIN_(a, b)
#define API(name) JOIN(MAP, name)
#define KSL(name) JOIN(LIB_PREFIX, name)

void API(_init)(MAP *map, uint64_t seed, const KSL(mem) *mem) {
  (void)seed;
  KSL(ksl_init)(&map->tree, KSL(ksl_uint64_less),
                KSL(ksl_uint64_less_search), sizeof(MAP_KEY), mem);
}
void API(_clear)(MAP *map) { KSL(ksl_clear)(&map->tree); }
void API(_free)(MAP *map) {
  if (map) KSL(ksl_free)(&map->tree);
}
int API(_insert)(MAP *map, MAP_KEY key, void *data) {
  assert(data);
  return KSL(ksl_insert)(&map->tree, NULL, &key, data);
}
void *API(_find)(const MAP *map, MAP_KEY key) {
  KSL(ksl_it) it = KSL(ksl_lower_bound)(&map->tree, &key);
  if (KSL(ksl_it_end)(&it) || *(const MAP_KEY *)KSL(ksl_it_key)(&it) != key)
    return NULL;
  return KSL(ksl_it_get)(&it);
}
int API(_remove)(MAP *map, MAP_KEY key) {
  return KSL(ksl_remove)(&map->tree, NULL, &key);
}
size_t API(_size)(const MAP *map) { return KSL(ksl_len)(&map->tree); }
int API(_each)(const MAP *map, int (*func)(void *, void *), void *ptr) {
  KSL(ksl_it) it = KSL(ksl_begin)(&map->tree);
  for (; !KSL(ksl_it_end)(&it); KSL(ksl_it_next)(&it)) {
    int rv = func(KSL(ksl_it_get)(&it), ptr);
    if (rv) return rv;
  }
  return 0;
}
