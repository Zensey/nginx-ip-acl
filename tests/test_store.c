/*
 * Unit tests for ngx_http_ip_acl_store.c — the per-list red-black tree.
 *
 * Built against nginx's own headers plus ngx_rbtree.c / ngx_crc32.c, no
 * running nginx needed. See tests/run.sh and the `test` Dockerfile stage.
 */

#include <stdio.h>
#include <stdlib.h>

#include "ngx_http_ip_acl_store.h"

/* ngx_crc32.c's table initialiser references these; the tests never call it. */
ngx_uint_t           ngx_pagesize;
ngx_uint_t           ngx_cacheline_size;
volatile ngx_cycle_t  *ngx_cycle;

void *
ngx_alloc(size_t size, ngx_log_t *log)
{
    (void) log;
    return malloc(size);
}

static int  failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            failures++;                                                      \
        }                                                                    \
    } while (0)

/* ── allocator that counts live nodes, so leaks and double frees show up ─── */

static long  live;

void *
ip_acl_test_alloc(size_t size)
{
    live++;
    return malloc(size);
}

void
ip_acl_test_free(void *p)
{
    live--;
    free(p);
}

static ngx_http_ip_acl_list_shm_t *
new_list(void)
{
    ngx_http_ip_acl_list_shm_t  *list = calloc(1, sizeof(*list));

    ngx_http_ip_acl_list_init(list);
    return list;
}

static ngx_http_ip_acl_node_t *
find(ngx_http_ip_acl_list_shm_t *list, const char *ip, time_t now)
{
    return ngx_http_ip_acl_lookup(list, NULL, (const u_char *) ip,
                                  strlen(ip), now);
}

static ngx_http_ip_acl_node_t *
add(ngx_http_ip_acl_list_shm_t *list, const char *ip, time_t expires)
{
    return ngx_http_ip_acl_insert(list, NULL, (const u_char *) ip,
                                  strlen(ip), expires);
}

/* ── tiny deterministic PRNG so failures are reproducible ────────────────── */

static unsigned long  rng_state = 12345;

static unsigned
rnd(void)
{
    rng_state = rng_state * 6364136223846793005UL + 1442695040888963407UL;
    return (unsigned) (rng_state >> 33);
}

static void
shuffle(unsigned *a, size_t n)
{
    size_t    i;
    unsigned  j, t;

    for (i = n; i > 1; i--) {
        j = rnd() % i;
        t = a[i - 1]; a[i - 1] = a[j]; a[j] = t;
    }
}

/* ── CRC32 collision finder (birthday search over IPv4-looking strings) ──── */

#define SEARCH_BITS   22
#define SEARCH_N      (1UL << SEARCH_BITS)

typedef struct {
    char  a[IP_ACL_ENTRY_LEN];
    char  b[IP_ACL_ENTRY_LEN];
} collision_t;

static void
candidate(unsigned long i, char *out)
{
    sprintf(out, "10.%lu.%lu.%lu", (i >> 16) & 255, (i >> 8) & 255, i & 255);
}

static int
cmp_u64(const void *x, const void *y)
{
    uint64_t  a = *(const uint64_t *) x, b = *(const uint64_t *) y;

    return a < b ? -1 : a > b;
}

/* Returns the number of distinct-string pairs sharing a CRC32 (up to max). */
static size_t
find_collisions(collision_t *out, size_t max)
{
    uint64_t  *v = malloc(SEARCH_N * sizeof(*v));
    char       s[IP_ACL_ENTRY_LEN];
    size_t     n = 0;
    unsigned long  i;

    for (i = 0; i < SEARCH_N; i++) {
        candidate(i, s);
        v[i] = ((uint64_t) ngx_http_ip_acl_hash_ip((u_char *) s, strlen(s))
                << 32) | i;
    }

    qsort(v, SEARCH_N, sizeof(*v), cmp_u64);

    for (i = 1; i < SEARCH_N && n < max; i++) {
        if ((v[i] >> 32) == (v[i - 1] >> 32)) {
            candidate((unsigned long) (v[i - 1] & 0xffffffff), out[n].a);
            candidate((unsigned long) (v[i] & 0xffffffff), out[n].b);
            n++;
        }
    }

    free(v);
    return n;
}

/* ── tests ───────────────────────────────────────────────────────────────── */

static void
test_basic(void)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();
    ngx_http_ip_acl_node_t      *n;

    printf("basic insert/lookup/evict\n");

    CHECK(find(list, "1.2.3.4", 100) == NULL);

    n = add(list, "1.2.3.4", 1000);
    CHECK(n != NULL);
    CHECK(list->count == 1);
    CHECK(find(list, "1.2.3.4", 100) == n);
    CHECK(find(list, "1.2.3.5", 100) == NULL);
    CHECK(find(list, "1.2.3.", 100) == NULL);       /* prefix is not a match */
    CHECK(find(list, "1.2.3.44", 100) == NULL);

    ngx_http_ip_acl_evict(list, NULL, n);
    CHECK(list->count == 0);
    CHECK(find(list, "1.2.3.4", 100) == NULL);
    CHECK(live == 0);

    free(list);
}

static void
test_expiry(void)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();

    printf("expired entry is evicted by lookup\n");

    add(list, "9.9.9.9", 1000);
    CHECK(find(list, "9.9.9.9", 999) != NULL);      /* still live            */
    CHECK(list->count == 1);
    CHECK(find(list, "9.9.9.9", 1000) == NULL);     /* expires <= now: gone  */
    CHECK(list->count == 0);
    CHECK(live == 0);

    free(list);
}

static void
test_expire_sweep(void)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();
    ngx_http_ip_acl_node_t      *n;
    char                         ip[IP_ACL_ENTRY_LEN];
    unsigned                     i;

    printf("sweep evicts every expired entry and only those\n");

    ngx_http_ip_acl_expire(list, NULL, 500);        /* empty list: no-op     */

    for (i = 0; i < 200; i++) {
        sprintf(ip, "172.16.0.%u", i);
        add(list, ip, (i % 2) ? 100 : 1000);        /* odd ones are expired  */
    }

    ngx_http_ip_acl_expire(list, NULL, 500);
    CHECK(list->count == 100);
    CHECK(live == 100);

    for (i = 0; i < 200; i++) {
        sprintf(ip, "172.16.0.%u", i);
        n = find(list, ip, 0);                      /* now=0: no lazy evict  */
        CHECK((n != NULL) == (i % 2 == 0));
    }

    ngx_http_ip_acl_expire(list, NULL, 1000);
    CHECK(list->count == 0);
    CHECK(live == 0);

    free(list);
}

static void
test_crc_collision_pair(const collision_t *c)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();
    ngx_http_ip_acl_node_t      *na, *nb;

    printf("two IPs with the same CRC32 (%s / %s)\n", c->a, c->b);

    CHECK(ngx_http_ip_acl_hash_ip((u_char *) c->a, strlen(c->a))
          == ngx_http_ip_acl_hash_ip((u_char *) c->b, strlen(c->b)));
    CHECK(strcmp(c->a, c->b) != 0);

    na = add(list, c->a, 1000);
    CHECK(find(list, c->b, 0) == NULL);             /* same key, other IP    */

    nb = add(list, c->b, 1000);
    CHECK(list->count == 2);
    CHECK(find(list, c->a, 0) == na);
    CHECK(find(list, c->b, 0) == nb);

    ngx_http_ip_acl_evict(list, NULL, na);
    CHECK(find(list, c->a, 0) == NULL);
    CHECK(find(list, c->b, 0) == nb);               /* sibling survives      */

    ngx_http_ip_acl_evict(list, NULL, nb);
    CHECK(list->count == 0);
    CHECK(live == 0);

    free(list);
}

/* An expired colliding entry must not shadow, or be confused with, its
 * live sibling.
 */
static void
test_crc_collision_expiry(const collision_t *c)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();
    ngx_http_ip_acl_node_t      *nb;

    printf("collision: expiring one IP leaves the other\n");

    add(list, c->a, 100);
    nb = add(list, c->b, 1000);

    CHECK(find(list, c->a, 500) == NULL);           /* a expired, evicted    */
    CHECK(list->count == 1);
    CHECK(find(list, c->b, 500) == nb);

    ngx_http_ip_acl_evict(list, NULL, nb);
    CHECK(live == 0);

    free(list);
}

/* Many colliding pairs among many unrelated keys, inserted and removed in
 * shuffled order. Rebalancing rotations move same-key nodes around (including
 * into each other's left subtrees), so this is what would catch a lookup that
 * only walks right on a key match.
 */
static void
test_crc_collision_stress(const collision_t *cs, size_t npairs, unsigned seed)
{
    ngx_http_ip_acl_list_shm_t  *list = new_list();
    ngx_http_ip_acl_node_t     **nodes;
    unsigned                    *order;
    size_t                       i, total, filler;
    char                         ip[IP_ACL_ENTRY_LEN];
    char                       (*names)[IP_ACL_ENTRY_LEN];

    printf("collision stress: %lu pairs + filler, seed %u\n",
           (unsigned long) npairs, seed);

    rng_state = seed;
    filler = npairs * 2;
    total = npairs * 2 + filler;

    names = malloc(total * sizeof(*names));
    nodes = calloc(total, sizeof(*nodes));
    order = malloc(total * sizeof(*order));

    for (i = 0; i < npairs; i++) {
        strcpy(names[2 * i], cs[i].a);
        strcpy(names[2 * i + 1], cs[i].b);
    }
    for (i = 0; i < filler; i++) {
        sprintf(ip, "192.168.%u.%u", (unsigned) (i >> 8), (unsigned) (i & 255));
        strcpy(names[npairs * 2 + i], ip);
    }

    for (i = 0; i < total; i++) { order[i] = (unsigned) i; }
    shuffle(order, total);
    for (i = 0; i < total; i++) {
        nodes[order[i]] = add(list, names[order[i]], 1000);
    }
    CHECK(list->count == total);

    for (i = 0; i < total; i++) {
        CHECK(find(list, names[i], 0) == nodes[i]);
    }

    /* remove a random half, then check the removed are gone and the rest
     * (collision siblings included) are untouched */
    shuffle(order, total);
    for (i = 0; i < total / 2; i++) {
        ngx_http_ip_acl_evict(list, NULL, nodes[order[i]]);
        nodes[order[i]] = NULL;
    }
    CHECK(list->count == total - total / 2);

    for (i = 0; i < total; i++) {
        CHECK(find(list, names[i], 0) == nodes[i]);
    }

    for (i = 0; i < total; i++) {
        if (nodes[i] != NULL) {
            ngx_http_ip_acl_evict(list, NULL, nodes[i]);
        }
    }
    CHECK(list->count == 0);
    CHECK(live == 0);

    free(names);
    free(nodes);
    free(order);
    free(list);
}

int
main(void)
{
    collision_t  *cs = malloc(2000 * sizeof(*cs));
    size_t        n;
    unsigned      seed;

    test_basic();
    test_expiry();
    test_expire_sweep();

    printf("searching for CRC32 collisions...\n");
    n = find_collisions(cs, 2000);
    printf("found %lu colliding pairs\n", (unsigned long) n);
    CHECK(n >= 100);

    if (n >= 100) {
        test_crc_collision_pair(&cs[0]);
        test_crc_collision_pair(&cs[n - 1]);
        test_crc_collision_expiry(&cs[1]);

        for (seed = 1; seed <= 20; seed++) {
            test_crc_collision_stress(cs, 100, seed);
        }
    }

    free(cs);

    printf("%s (%d failure%s)\n", failures ? "FAILED" : "OK", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
