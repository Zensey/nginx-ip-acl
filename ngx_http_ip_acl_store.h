/*
 * ngx_http_ip_acl_store.h
 *
 * The per-list red-black tree of IP entries, split out of the module so it
 * can be unit-tested without a running nginx: memory comes from a caller-
 * supplied pool (IP_ACL_NODE_ALLOC) and "now" is a parameter. Locking is the caller's job —
 * every function here expects list->lock to be held (or no concurrency).
 */

#ifndef _NGX_HTTP_IP_ACL_STORE_H_INCLUDED_
#define _NGX_HTTP_IP_ACL_STORE_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

#define IP_ACL_ENTRY_LEN     46     /* max IP string length (IPv6 + NUL)      */
#define IP_ACL_LIST_NAME_LEN 32     /* max list name length (+ NUL)           */

/* Dynamic shared-memory node stored in a list's red-black tree. */
typedef struct {
    ngx_rbtree_node_t  node;
    u_char             ip[IP_ACL_ENTRY_LEN];
    ngx_uint_t         len;
    time_t             expires;
} ngx_http_ip_acl_node_t;

/* One named list's shared state: its own spinlock, count and tree, so
 * independent lists never contend with each other.
 */
typedef struct {
    ngx_atomic_t         lock;
    ngx_uint_t           count;
    ngx_rbtree_t         tree;
    ngx_rbtree_node_t    sentinel;
    u_char               name[IP_ACL_LIST_NAME_LEN];
    ngx_uint_t           name_len;
} ngx_http_ip_acl_list_shm_t;

/* Where tree nodes come from. `pool` is whatever the module passes through
 * (its slab pool); the unit tests build with -DIP_ACL_STORE_TEST and supply
 * ip_acl_test_alloc()/ip_acl_test_free() instead, so no nginx slab is needed.
 */
#ifdef IP_ACL_STORE_TEST
void *ip_acl_test_alloc(size_t size);
void  ip_acl_test_free(void *p);
#define IP_ACL_NODE_ALLOC(pool, size)  ip_acl_test_alloc(size)
#define IP_ACL_NODE_FREE(pool, p)      ip_acl_test_free(p)
#else
#define IP_ACL_NODE_ALLOC(pool, size)  ngx_slab_alloc((ngx_slab_pool_t *) (pool), (size))
#define IP_ACL_NODE_FREE(pool, p)      ngx_slab_free((ngx_slab_pool_t *) (pool), (p))
#endif

ngx_rbtree_key_t ngx_http_ip_acl_hash_ip(const u_char *ip, size_t len);

/* Prepares an empty tree in an already zeroed list. */
void ngx_http_ip_acl_list_init(ngx_http_ip_acl_list_shm_t *list);

/* Removes a node from the tree and returns its memory to the allocator. */
void ngx_http_ip_acl_evict(ngx_http_ip_acl_list_shm_t *list,
    void *pool, ngx_http_ip_acl_node_t *ban);

/* Finds a live entry for the exact IP string. An expired match is evicted
 * on the spot and reported as not found.
 */
ngx_http_ip_acl_node_t *ngx_http_ip_acl_lookup(
    ngx_http_ip_acl_list_shm_t *list, void *pool,
    const u_char *ip, size_t len, time_t now);

/* Evicts every expired entry in the list. */
void ngx_http_ip_acl_expire(ngx_http_ip_acl_list_shm_t *list, void *pool,
    time_t now);

/* Adds a new node (does not check for an existing one — look up first).
 * Returns NULL if the allocator is out of memory.
 */
ngx_http_ip_acl_node_t *ngx_http_ip_acl_insert(
    ngx_http_ip_acl_list_shm_t *list, void *pool,
    const u_char *ip, size_t len, time_t expires);

#endif /* _NGX_HTTP_IP_ACL_STORE_H_INCLUDED_ */
