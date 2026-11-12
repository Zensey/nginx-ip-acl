/*
 * ngx_http_ip_acl_store.c — see ngx_http_ip_acl_store.h
 */

#include "ngx_http_ip_acl_store.h"

ngx_rbtree_key_t
ngx_http_ip_acl_hash_ip(const u_char *ip, size_t len)
{
    return ngx_crc32_long((u_char *) ip, len);
}

void
ngx_http_ip_acl_list_init(ngx_http_ip_acl_list_shm_t *list)
{
    ngx_rbtree_init(&list->tree, &list->sentinel, ngx_rbtree_insert_value);
}

void
ngx_http_ip_acl_evict(ngx_http_ip_acl_list_shm_t *list,
    void *pool, ngx_http_ip_acl_node_t *ban)
{
    ngx_rbtree_delete(&list->tree, &ban->node);
    IP_ACL_NODE_FREE(pool, ban);
    list->count--;
}

ngx_http_ip_acl_node_t *
ngx_http_ip_acl_lookup(ngx_http_ip_acl_list_shm_t *list,
    void *pool, const u_char *ip, size_t len,
    time_t now)
{
    ngx_rbtree_key_t        key;
    ngx_rbtree_node_t      *node, *lower;
    ngx_http_ip_acl_node_t *ban;

    key = ngx_http_ip_acl_hash_ip(ip, len);

    /* On a hash collision (two IPs sharing a CRC32 key), the node inserted
     * second starts out in the first node's right subtree — but red-black
     * rebalancing rotations can later relocate it into that node's LEFT
     * subtree while keeping the tree valid, so "keep walking right on a
     * key match" can walk straight past a real match. What rotations do
     * preserve is in-order position, so every node sharing a key is always
     * contiguous in the tree's in-order sequence. Find the leftmost node
     * with key >= ours (a standard lower-bound descent, ignoring IP
     * entirely), then walk forward via in-order successor while the key
     * still matches, checking each node's IP in turn.
     */
    node = list->tree.root;
    lower = NULL;
    while (node != &list->sentinel) {
        if (key <= node->key) {
            lower = node;
            node = node->left;
        } else {
            node = node->right;
        }
    }

    for (node = lower;
         node != NULL && node != &list->sentinel && node->key == key;
         node = ngx_rbtree_next(&list->tree, node))
    {
        ban = ngx_rbtree_data(node, ngx_http_ip_acl_node_t, node);
        if (ban->len == len && ngx_memcmp(ban->ip, ip, len) == 0) {
            if (ban->expires <= now) {
                ngx_http_ip_acl_evict(list, pool, ban);
                return NULL;
            }
            return ban;
        }
    }

    return NULL;
}

void
ngx_http_ip_acl_expire(ngx_http_ip_acl_list_shm_t *list, void *pool,
    time_t now)
{
    ngx_rbtree_node_t       *node, *next;
    ngx_http_ip_acl_node_t  *ban;

    if (list->tree.root == &list->sentinel) {
        return;
    }

    for (node = ngx_rbtree_min(list->tree.root, &list->sentinel);
         node != NULL;
         node = next)
    {
        next = ngx_rbtree_next(&list->tree, node);
        ban = ngx_rbtree_data(node, ngx_http_ip_acl_node_t, node);

        if (ban->expires <= now) {
            ngx_http_ip_acl_evict(list, pool, ban);
        }
    }
}

ngx_http_ip_acl_node_t *
ngx_http_ip_acl_insert(ngx_http_ip_acl_list_shm_t *list,
    void *pool, const u_char *ip, size_t len,
    time_t expires)
{
    ngx_http_ip_acl_node_t  *node;

    node = IP_ACL_NODE_ALLOC(pool, sizeof(ngx_http_ip_acl_node_t));
    if (node == NULL) {
        return NULL;
    }

    ngx_memzero(node, sizeof(*node));
    ngx_memcpy(node->ip, ip, len);
    node->len = (ngx_uint_t) len;
    node->expires = expires;
    node->node.left = &list->sentinel;
    node->node.right = &list->sentinel;
    node->node.parent = &list->sentinel;
    ngx_rbt_red(&node->node);
    node->node.key = ngx_http_ip_acl_hash_ip(node->ip, node->len);
    ngx_rbtree_insert(&list->tree, &node->node);
    list->count++;

    return node;
}
