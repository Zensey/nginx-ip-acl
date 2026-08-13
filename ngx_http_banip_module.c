/*
 * ngx_http_banip_module.c
 *
 * NGINX dynamic module (C) — bans IP addresses with dynamic runtime control.
 *
 * Static bans (config-file):
 *   ban_ip <ip>;          — allowed in http{}, server{}, location{}
 *
 * Dynamic bans (Unix socket, shared across all workers):
 *   ban_ip_socket <path>; — allowed in http{} only
 *
 *   Send a line to the socket:
 *     +1.2.3.4      ban an IPv4 or IPv6 address (expires after 1h; re-banning
 *                   an already-banned IP refreshes its expiry)
 *     -1.2.3.4      unban
 *     list          dump current dynamic ban list (one IP per line)
 *
 * The dynamic ban list lives in an nginx shared-memory zone so every worker
 * sees every change instantly.  Each worker spawns one POSIX thread to accept
 * connections on the socket.  A spinlock (ngx_atomic_t) serialises writes.
 * Expired entries are evicted lazily — on lookup, and while walking the tree
 * for `list` — rather than by a background sweep.
 *
 * Build (inside c/):
 *   /path/to/nginx-src/configure --with-compat --add-dynamic-module=$(pwd)
 *   make modules
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* ── tunables ────────────────────────────────────────────────────────────── */

#define BANIP_ENTRY_LEN     46     /* max IP string length (IPv6 + NUL)      */
#define BANIP_SHM_NAME      "banip_shm"
#define BANIP_SHM_SIZE      (128 * 1024)   /* enough for slab metadata + dynamic nodes */
#define BANIP_TTL_SEC       3600   /* dynamic bans auto-expire after 1 hour  */

/* client->buffer sizing: '+'/'-' command prefix + "\r\n" + NUL terminator */
#define BANIP_CMD_OVERHEAD  4

/* ngx_spinlock() arguments: value stored in the lock while held, and the
 * number of busy-spin iterations attempted before sched_yield().
 */
#define BANIP_SPINLOCK_VALUE  1
#define BANIP_SPINLOCK_SPINS  2048

#define ngx_http_banip_lock(shm) \
    ngx_spinlock(&(shm)->lock, BANIP_SPINLOCK_VALUE, BANIP_SPINLOCK_SPINS)

#define BANIP_LIST_MAX_RETRIES  4

/* Sends a string literal as the client response; sizeof(text) - 1 keeps the
 * byte count in sync with the literal so it can never drift out of step.
 */
#define ngx_http_banip_reply(client, text) \
    ngx_http_banip_set_response((client), (const u_char *) (text), \
                                 sizeof(text) - 1)

/* Dynamic shared-memory node stored in a red-black tree. */
typedef struct {
    ngx_rbtree_node_t  node;
    u_char             ip[BANIP_ENTRY_LEN];
    ngx_uint_t         len;
    time_t             expires;
} ngx_http_banip_node_t;

typedef struct {
    char        buffer[BANIP_ENTRY_LEN + BANIP_CMD_OVERHEAD];
    ngx_uint_t  length;
    u_char     *response;
    size_t      response_len;
    size_t      response_sent;
} ngx_http_banip_client_t;

/* Shared state for bans lives in memory allocated from the NGINX slab pool.
 * The slab pool itself is stored at the start of the shared-memory zone and is
 * managed by nginx; the actual ban tree is allocated from that pool so it does
 * not collide with the allocator metadata.
 */
typedef struct {
    ngx_atomic_t         lock;
    ngx_uint_t           count;
    ngx_rbtree_t         tree;
    ngx_rbtree_node_t    sentinel;
} ngx_http_banip_shm_t;

static ngx_http_banip_shm_t  *ngx_http_banip_shm;   /* pointer to tree state */
static ngx_slab_pool_t        *ngx_http_banip_slab_pool;

static ngx_rbtree_key_t
ngx_http_banip_hash_ip(const u_char *ip, size_t len)
{
    return ngx_crc32_long((u_char *) ip, len);
}

/* Removes an expired (or otherwise doomed) node from the tree and returns its
 * memory to the slab pool.  Caller must hold shm->lock.
 */
static void
ngx_http_banip_evict(ngx_http_banip_shm_t *shm, ngx_http_banip_node_t *ban)
{
    ngx_rbtree_delete(&shm->tree, &ban->node);
    ngx_slab_free(ngx_http_banip_slab_pool, ban);
    shm->count--;
}

static ngx_http_banip_node_t *
ngx_http_banip_lookup(ngx_http_banip_shm_t *shm, const u_char *ip, size_t len)
{
    ngx_rbtree_key_t       key;
    ngx_rbtree_node_t     *node;
    ngx_http_banip_node_t *ban;
    time_t                  now;

    key = ngx_http_banip_hash_ip(ip, len);
    now = ngx_time();

    node = shm->tree.root;
    while (node != &shm->sentinel) {
        if (key < node->key) {
            node = node->left;
            continue;
        }

        /* key >= node->key. ngx_rbtree_insert_value() places nodes with
         * equal keys to the right of ones already in the tree, so any
         * other node sharing our key can only be this node itself or
         * something in its right subtree — never its left. Check this
         * node on a hash collision (key match, IP mismatch) and keep
         * walking right rather than only checking the first match found.
         */
        if (key == node->key) {
            ban = ngx_rbtree_data(node, ngx_http_banip_node_t, node);
            if (ban->len == len && ngx_memcmp(ban->ip, ip, len) == 0) {
                if (ban->expires <= now) {
                    ngx_http_banip_evict(shm, ban);
                    return NULL;
                }
                return ban;
            }
        }

        node = node->right;
    }

    return NULL;
}

/* ── main (http-block) config ─────────────────────────────────────────────── */

typedef struct {
    ngx_str_t              socket_path;
    ngx_shm_zone_t        *shm_zone;
    ngx_listening_t       *listener;
} ngx_http_banip_main_conf_t;

/* ── forward declarations ─────────────────────────────────────────────────── */

static ngx_int_t  ngx_http_banip_handler(ngx_http_request_t *r);
static void      *ngx_http_banip_create_main_conf(ngx_conf_t *cf);
static ngx_int_t  ngx_http_banip_postconfiguration(ngx_conf_t *cf);
static char      *ngx_http_banip_set_socket(ngx_conf_t *cf,
                      ngx_command_t *cmd, void *conf);
static ngx_int_t  ngx_http_banip_init_zone(ngx_shm_zone_t *shm_zone,
                      void *data);
static ngx_int_t  ngx_http_banip_init_process(ngx_cycle_t *cycle);
static void       ngx_http_banip_init_connection(ngx_connection_t *client);
static void       ngx_http_banip_client_handler(ngx_event_t *ev);
static void       ngx_http_banip_write_handler(ngx_event_t *ev);
static void       ngx_http_banip_close_client(ngx_connection_t *client);
static void       ngx_http_banip_handle_command(ngx_connection_t *client, char *buf,
                      size_t length);
static ngx_int_t  ngx_http_banip_set_response(ngx_connection_t *client,
                      const u_char *response, size_t length);

/* ── directives ───────────────────────────────────────────────────────────── */

static ngx_command_t  ngx_http_banip_commands[] = {

    { ngx_string("ban_ip_socket"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_banip_set_socket,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};

/* ── module context ───────────────────────────────────────────────────────── */

static ngx_http_module_t  ngx_http_banip_module_ctx = {
    NULL,                                /* preconfiguration   */
    ngx_http_banip_postconfiguration,    /* postconfiguration  */
    ngx_http_banip_create_main_conf,     /* create main conf   */
    NULL,                                /* init main conf     */
    NULL,                                /* create srv conf    */
    NULL,                                /* merge srv conf     */
    NULL,
    NULL
};

/* ── module definition ────────────────────────────────────────────────────── */

ngx_module_t  ngx_http_banip_module = {
    NGX_MODULE_V1,
    &ngx_http_banip_module_ctx,
    ngx_http_banip_commands,
    NGX_HTTP_MODULE,
    NULL,                                /* init master        */
    NULL,                                /* init module        */
    ngx_http_banip_init_process,         /* init process       */
    NULL,                                /* init thread        */
    NULL,                                /* exit thread        */
    NULL,                                /* exit process       */
    NULL,                                /* exit master        */
    NGX_MODULE_V1_PADDING
};

/* ════════════════════════════════════════════════════════════════════════════
 * Config callbacks
 * ════════════════════════════════════════════════════════════════════════════ */

static void *
ngx_http_banip_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_banip_main_conf_t  *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_banip_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }
    ngx_str_null(&mcf->socket_path);
    mcf->shm_zone = NULL;
    mcf->listener = NULL;
    return mcf;
}

/* ── ban_ip_socket directive ──────────────────────────────────────────────── */

static char *
ngx_http_banip_set_socket(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_banip_main_conf_t  *mcf = conf;
    ngx_str_t                   *value;
    ngx_shm_zone_t              *shm_zone;
    ngx_listening_t             *listener;
    struct sockaddr_un          *addr;
    size_t                       shm_size;

    value = cf->args->elts;
    if (mcf->listener != NULL) {
        return "is duplicate";
    }

    if (value[1].len >= sizeof(addr->sun_path)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "banip: socket path is too long");
        return NGX_CONF_ERROR;
    }

    mcf->socket_path = value[1];

    addr = ngx_pcalloc(cf->pool, sizeof(struct sockaddr_un));
    if (addr == NULL) {
        return NGX_CONF_ERROR;
    }
    addr->sun_family = AF_UNIX;
    ngx_cpystrn((u_char *) addr->sun_path, value[1].data,
                sizeof(addr->sun_path));

    listener = ngx_create_listening(cf, (struct sockaddr *) addr,
                                    sizeof(struct sockaddr_un));
    if (listener == NULL) {
        return NGX_CONF_ERROR;
    }
    listener->handler = ngx_http_banip_init_connection;
    listener->logp = cf->log;
    listener->pool_size = NGX_DEFAULT_POOL_SIZE;
    mcf->listener = listener;

    /* The shared-memory zone must be large enough for the slab allocator,
     * not just for the struct metadata.  The block size also needs room for
     * all red-black tree nodes as dynamic bans are added at runtime.
     */
    shm_size = BANIP_SHM_SIZE;

    shm_zone = ngx_shared_memory_add(cf,
                   &(ngx_str_t) ngx_string(BANIP_SHM_NAME),
                   shm_size,
                   &ngx_http_banip_module);
    if (shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    shm_zone->init = ngx_http_banip_init_zone;
    shm_zone->data = NULL;
    mcf->shm_zone  = shm_zone;

    return NGX_CONF_OK;
}

/* ── shared-memory zone init (called once per nginx start/reload) ─────────── */

static ngx_int_t
ngx_http_banip_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t       *shpool;
    ngx_http_banip_shm_t  *shm;

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (data) {
        shm = data;
    } else {
        shm = ngx_slab_alloc(shpool, sizeof(ngx_http_banip_shm_t));
        if (shm == NULL) {
            return NGX_ERROR;
        }

        ngx_memzero(shm, sizeof(ngx_http_banip_shm_t));
        ngx_rbtree_init(&shm->tree, &shm->sentinel,
                        ngx_rbtree_insert_value);
    }

    shm_zone->data          = shm;
    ngx_http_banip_shm      = shm;
    ngx_http_banip_slab_pool = shpool;
    return NGX_OK;
}

/* ── postconfiguration ────────────────────────────────────────────────────── */

static ngx_int_t
ngx_http_banip_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_handler_pt        *h;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_banip_handler;
    return NGX_OK;
}

/* ════════════════════════════════════════════════════════════════════════════
 * Process lifecycle
 * ════════════════════════════════════════════════════════════════════════════ */

static ngx_int_t
ngx_http_banip_init_process(ngx_cycle_t *cycle)
{
    ngx_http_banip_main_conf_t  *mcf;

    mcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_banip_module);
    if (mcf == NULL || mcf->socket_path.len == 0) {
        return NGX_OK;   /* no socket configured — static bans only */
    }

    /* Wire up the shm pointer for this worker. */
    if (mcf->shm_zone && mcf->shm_zone->data) {
        ngx_http_banip_shm = mcf->shm_zone->data;
        ngx_http_banip_slab_pool = (ngx_slab_pool_t *) mcf->shm_zone->shm.addr;
    }

    return NGX_OK;
}

/* ════════════════════════════════════════════════════════════════════════════
 * Unix socket event handlers
 * ════════════════════════════════════════════════════════════════════════════ */

static void
ngx_http_banip_init_connection(ngx_connection_t *client)
{
    ngx_http_banip_client_t  *context;

    context = ngx_pcalloc(client->pool, sizeof(ngx_http_banip_client_t));
    if (context == NULL) {
        ngx_http_banip_close_client(client);
        return;
    }

    client->data = context;
    client->read->handler = ngx_http_banip_client_handler;
    client->write->handler = ngx_http_banip_write_handler;
    if (ngx_add_event(client->read, NGX_READ_EVENT, 0) != NGX_OK) {
        ngx_http_banip_close_client(client);
    }
}

/*
 * Protocol (line-oriented, one command per connection):
 *   +<ip>   ban
 *   -<ip>   unban
 *   list    dump all dynamic bans, one per line
 */
static void
ngx_http_banip_client_handler(ngx_event_t *ev)
{
    ngx_connection_t       *client;
    ngx_http_banip_client_t *context;
    ssize_t                 n;

    client = ev->data;
    context = client->data;
    n = client->recv(client, (u_char *) context->buffer + context->length,
                     sizeof(context->buffer) - 1 - context->length);
    if (n == NGX_AGAIN) {
        return;
    }

    if (n > 0) {
        context->length += (ngx_uint_t) n;
        context->buffer[context->length] = '\0';
        ngx_http_banip_handle_command(client, context->buffer,
                                      context->length);
    }

    ngx_http_banip_write_handler(client->write);
}

static void
ngx_http_banip_write_handler(ngx_event_t *ev)
{
    ngx_connection_t       *client;
    ngx_http_banip_client_t *context;
    ssize_t                 n;

    client = ev->data;
    context = client->data;

    while (context->response_sent < context->response_len) {
        n = client->send(client, context->response + context->response_sent,
                         context->response_len - context->response_sent);
        if (n == NGX_AGAIN) {
            if (!client->write->active
                && ngx_add_event(client->write, NGX_WRITE_EVENT, 0) != NGX_OK)
            {
                ngx_http_banip_close_client(client);
            }
            return;
        }

        if (n == NGX_ERROR || n == 0) {
            ngx_http_banip_close_client(client);
            return;
        }

        context->response_sent += (size_t) n;
    }

    ngx_http_banip_close_client(client);
}

static void
ngx_http_banip_close_client(ngx_connection_t *client)
{
    ngx_pool_t  *pool;

    client->destroyed = 1;
    pool = client->pool;
    ngx_close_connection(client);
    ngx_destroy_pool(pool);
}

static void
ngx_http_banip_handle_command(ngx_connection_t *client, char *buf, size_t n)
{
    ngx_http_banip_client_t *context;
    char                  *ip;
    ngx_http_banip_node_t *node, *found;
    ngx_rbtree_node_t     *tree_node;
    size_t                  response_len;
    ngx_uint_t              count;
    ngx_uint_t              attempt;
    ngx_uint_t              hold_lock;

    context = client->data;

    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        n--;
    }
    buf[n] = '\0';

    if (ngx_http_banip_shm == NULL) {
        (void) ngx_http_banip_reply(client, "ERR no shared memory\n");
        return;
    }

    if (buf[0] == '+') {
        ip = buf + 1;
        if (strlen(ip) == 0 || strlen(ip) >= BANIP_ENTRY_LEN) {
            (void) ngx_http_banip_reply(client, "ERR invalid ip\n");
            return;
        }

        ngx_http_banip_lock(ngx_http_banip_shm);

        found = ngx_http_banip_lookup(ngx_http_banip_shm,
                                     (u_char *) ip, strlen(ip));

        if (found != NULL) {
            /* already banned: re-banning refreshes the expiry */
            found->expires = ngx_time() + BANIP_TTL_SEC;

        } else {
            node = ngx_slab_alloc(ngx_http_banip_slab_pool,
                                  sizeof(ngx_http_banip_node_t));
            if (node == NULL) {
                ngx_unlock(&ngx_http_banip_shm->lock);
                (void) ngx_http_banip_reply(client, "ERR no memory\n");
                return;
            }

            ngx_memzero(node, sizeof(*node));
            ngx_memcpy(node->ip, ip, strlen(ip));
            node->len = (ngx_uint_t) strlen(ip);
            node->expires = ngx_time() + BANIP_TTL_SEC;
            node->node.left = &ngx_http_banip_shm->sentinel;
            node->node.right = &ngx_http_banip_shm->sentinel;
            node->node.parent = &ngx_http_banip_shm->sentinel;
            ngx_rbt_red(&node->node);
            node->node.key = ngx_http_banip_hash_ip(node->ip, node->len);
            ngx_rbtree_insert(&ngx_http_banip_shm->tree, &node->node);
            ngx_http_banip_shm->count++;
        }

        ngx_unlock(&ngx_http_banip_shm->lock);
        (void) ngx_http_banip_reply(client, "OK\n");

    } else if (buf[0] == '-') {
        ip = buf + 1;

        ngx_http_banip_lock(ngx_http_banip_shm);

        found = ngx_http_banip_lookup(ngx_http_banip_shm,
                                     (u_char *) ip, strlen(ip));

        if (found != NULL) {
            ngx_http_banip_evict(ngx_http_banip_shm, found);
        }

        ngx_unlock(&ngx_http_banip_shm->lock);
        (void) ngx_http_banip_reply(client, "OK\n");

    } else if (ngx_strncmp(buf, "list", sizeof("list") - 1) == 0) {
        for (attempt = 0; ; attempt++) {
            /* On the final attempt, keep the lock held from the count
             * snapshot straight through the allocation and the walk, so
             * the count cannot grow out from under us and no further
             * retry is possible or necessary.
             */
            hold_lock = (attempt >= BANIP_LIST_MAX_RETRIES);

            ngx_http_banip_lock(ngx_http_banip_shm);
            count = ngx_http_banip_shm->count;
            if (!hold_lock) {
                ngx_unlock(&ngx_http_banip_shm->lock);
            }

            response_len = count * BANIP_ENTRY_LEN;
            context->response = ngx_pnalloc(client->pool, response_len);
            if (context->response == NULL && response_len != 0) {
                if (hold_lock) {
                    ngx_unlock(&ngx_http_banip_shm->lock);
                }
                (void) ngx_http_banip_reply(client, "ERR no memory\n");
                return;
            }
            context->response_len = 0;
            context->response_sent = 0;

            if (!hold_lock) {
                ngx_http_banip_lock(ngx_http_banip_shm);

                if (ngx_http_banip_shm->count > count) {
                    /* list grew since the size was snapshotted outside
                     * the lock; retry with a fresh snapshot rather than
                     * risk an overflow or send a silently truncated
                     * response.
                     */
                    ngx_unlock(&ngx_http_banip_shm->lock);
                    continue;
                }
            }

            if (ngx_http_banip_shm->tree.root
                != &ngx_http_banip_shm->sentinel)
            {
                ngx_rbtree_node_t  *next;
                time_t               now = ngx_time();

                tree_node = ngx_rbtree_min(ngx_http_banip_shm->tree.root,
                                          &ngx_http_banip_shm->sentinel);
                while (tree_node != NULL) {
                    found = ngx_rbtree_data(tree_node, ngx_http_banip_node_t, node);
                    next = ngx_rbtree_next(&ngx_http_banip_shm->tree, tree_node);

                    if (found->expires <= now) {
                        ngx_http_banip_evict(ngx_http_banip_shm, found);
                    } else {
                        ngx_memcpy(context->response + context->response_len,
                                   found->ip, found->len);
                        context->response_len += found->len;
                        context->response[context->response_len++] = '\n';
                    }

                    tree_node = next;
                }
            }

            ngx_unlock(&ngx_http_banip_shm->lock);
            break;
        }

    } else {
        (void) ngx_http_banip_reply(client, "ERR unknown command\n");
    }
}

static ngx_int_t
ngx_http_banip_set_response(ngx_connection_t *client, const u_char *response,
    size_t length)
{
    ngx_http_banip_client_t  *context;

    context = client->data;
    context->response = ngx_pnalloc(client->pool, length);
    if (context->response == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(context->response, response, length);
    context->response_len = length;
    context->response_sent = 0;
    return NGX_OK;
}

/* ════════════════════════════════════════════════════════════════════════════
 * ACCESS phase handler
 * ════════════════════════════════════════════════════════════════════════════ */

static ngx_int_t
ngx_http_banip_handler(ngx_http_request_t *r)
{
    ngx_str_t                  client_addr;
    ngx_http_banip_node_t     *found;

    client_addr = r->connection->addr_text;

    if (ngx_http_banip_shm == NULL) {
        return NGX_DECLINED;
    }

    /* Check dynamic ban list from shared memory. count is read under the
     * lock (not as an unlocked fast-path check) so a ban added by another
     * worker can't be missed for this request.
     */
    ngx_http_banip_lock(ngx_http_banip_shm);

    if (ngx_http_banip_shm->count == 0) {
        ngx_unlock(&ngx_http_banip_shm->lock);
        return NGX_DECLINED;
    }

    found = ngx_http_banip_lookup(ngx_http_banip_shm,
                                  client_addr.data, client_addr.len);
    if (found != NULL) {
        ngx_unlock(&ngx_http_banip_shm->lock);
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "banip: dynamic block %V", &client_addr);
        return NGX_HTTP_FORBIDDEN;
    }

    ngx_unlock(&ngx_http_banip_shm->lock);
    return NGX_DECLINED;
}
