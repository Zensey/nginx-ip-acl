/*
 * ngx_http_banip_module.c
 *
 * NGINX dynamic module (C) — bans IP addresses with dynamic runtime control.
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
 * Persistence to disk (optional):
 *   ban_ip_persist_file <path>; — allowed in http{} only, requires
 *                                 ban_ip_socket to also be configured
 *
 *   Worker 0 snapshots the current (non-expired) ban list to <path> every
 *   BANIP_PERSIST_INTERVAL_MS, and once more on that worker's shutdown. The
 *   file is written to "<path>.tmp" and renamed into place so a reader never
 *   sees a partial write. On startup, the file (if any) is loaded back into
 *   the shared tree before the first request is served.
 *
 * Build
 *   /path/to/nginx-src/configure --with-compat --add-dynamic-module=$(pwd)
 *   make modules
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>

/* ── tunables ────────────────────────────────────────────────────────────── */

#define BANIP_ENTRY_LEN     46     /* max IP string length (IPv6 + NUL)      */
#define BANIP_SHM_NAME      "banip_shm"
#define BANIP_SHM_SIZE      (128 * 1024)   /* enough for slab metadata + dynamic nodes */
#define BANIP_TTL_SEC       3600   /* dynamic bans auto-expire after 1 hour  */

#define BANIP_PERSIST_INTERVAL_MS  60000   /* periodic save cadence: 60s     */
#define BANIP_PERSIST_PATH_MAX     460     /* leaves room for a stack ".tmp" buffer */
#define BANIP_TIME_MAX_LEN         20      /* digits in a 64-bit time_t, generously */

/* client->buffer sizing: '+'/'-' command prefix + "\r\n" + NUL terminator */
#define BANIP_CMD_OVERHEAD  4

/* ngx_spinlock() arguments: value stored in the lock while held, and the
 * number of busy-spin iterations attempted before sched_yield().
 */
#define BANIP_SPINLOCK_VALUE  1
#define BANIP_SPINLOCK_SPINS  2048

#define ngx_http_banip_lock(shm) \
    ngx_spinlock(&(shm)->lock, BANIP_SPINLOCK_VALUE, BANIP_SPINLOCK_SPINS)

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
static ngx_str_t              ngx_http_banip_persist_path = ngx_null_string;
static ngx_event_t            ngx_http_banip_persist_event;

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
    ngx_rbtree_node_t     *node, *lower;
    ngx_http_banip_node_t *ban;
    time_t                  now;

    key = ngx_http_banip_hash_ip(ip, len);
    now = ngx_time();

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
    node = shm->tree.root;
    lower = NULL;
    while (node != &shm->sentinel) {
        if (key <= node->key) {
            lower = node;
            node = node->left;
        } else {
            node = node->right;
        }
    }

    for (node = lower;
         node != NULL && node != &shm->sentinel && node->key == key;
         node = ngx_rbtree_next(&shm->tree, node))
    {
        ban = ngx_rbtree_data(node, ngx_http_banip_node_t, node);
        if (ban->len == len && ngx_memcmp(ban->ip, ip, len) == 0) {
            if (ban->expires <= now) {
                ngx_http_banip_evict(shm, ban);
                return NULL;
            }
            return ban;
        }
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
static char      *ngx_http_banip_set_persist_file(ngx_conf_t *cf,
                      ngx_command_t *cmd, void *conf);
static ngx_int_t  ngx_http_banip_init_zone(ngx_shm_zone_t *shm_zone,
                      void *data);
static void       ngx_http_banip_load(ngx_http_banip_shm_t *shm,
                      ngx_slab_pool_t *shpool, ngx_log_t *log);
static ngx_int_t  ngx_http_banip_init_process(ngx_cycle_t *cycle);
static void       ngx_http_banip_exit_process(ngx_cycle_t *cycle);
static void       ngx_http_banip_persist_handler(ngx_event_t *ev);
static void       ngx_http_banip_persist_save(ngx_log_t *log);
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

    { ngx_string("ban_ip_persist_file"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_banip_set_persist_file,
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
    ngx_http_banip_exit_process,         /* exit process       */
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

/* ── ban_ip_persist_file directive ────────────────────────────────────────── */

static char *
ngx_http_banip_set_persist_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t  *value;

    if (ngx_http_banip_persist_path.len != 0) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (value[1].len >= BANIP_PERSIST_PATH_MAX) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "banip: persist file path is too long");
        return NGX_CONF_ERROR;
    }

    /* cf->args elements are NUL-terminated in place by the config tokenizer,
     * so this can be used directly as a C string later (fopen/rename).
     */
    ngx_http_banip_persist_path = value[1];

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

        ngx_http_banip_load(shm, shpool, shm_zone->shm.log);
    }

    shm_zone->data          = shm;
    ngx_http_banip_shm      = shm;
    ngx_http_banip_slab_pool = shpool;
    return NGX_OK;
}

/* Reads a persisted ban list (if configured and the file exists) back into
 * a freshly-allocated tree. Runs once, in the master process, before any
 * worker forks — so no locking is needed here. Lines are "<ip> <expires>\n";
 * malformed lines and already-expired entries are skipped. A read failure or
 * a corrupt line is logged and treated as "nothing more to load" rather than
 * failing nginx startup.
 */
static void
ngx_http_banip_load(ngx_http_banip_shm_t *shm, ngx_slab_pool_t *shpool,
    ngx_log_t *log)
{
    FILE                   *f;
    char                    line[BANIP_ENTRY_LEN + BANIP_TIME_MAX_LEN + 2];
    char                   *sep;
    size_t                  len;
    time_t                  expires, now;
    ngx_uint_t              loaded;
    ngx_http_banip_node_t  *node;

    if (ngx_http_banip_persist_path.len == 0) {
        return;
    }

    f = fopen((char *) ngx_http_banip_persist_path.data, "r");
    if (f == NULL) {
        return;   /* nothing persisted yet (or unreadable) — start empty */
    }

    now = ngx_time();
    loaded = 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        sep = strchr(line, ' ');
        if (sep == NULL) {
            continue;
        }

        *sep = '\0';
        len = strlen(line);
        if (len == 0 || len >= BANIP_ENTRY_LEN) {
            continue;
        }

        expires = (time_t) atol(sep + 1);
        if (expires <= now) {
            continue;   /* stale entry from before a restart — drop it */
        }

        node = ngx_slab_alloc(shpool, sizeof(ngx_http_banip_node_t));
        if (node == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "banip: shared memory exhausted while loading "
                          "\"%V\", stopping early (%ui entries loaded)",
                          &ngx_http_banip_persist_path, loaded);
            break;
        }

        ngx_memzero(node, sizeof(*node));
        ngx_memcpy(node->ip, line, len);
        node->len = (ngx_uint_t) len;
        node->expires = expires;
        node->node.left = &shm->sentinel;
        node->node.right = &shm->sentinel;
        node->node.parent = &shm->sentinel;
        ngx_rbt_red(&node->node);
        node->node.key = ngx_http_banip_hash_ip(node->ip, node->len);
        ngx_rbtree_insert(&shm->tree, &node->node);
        shm->count++;
        loaded++;
    }

    fclose(f);

    if (loaded > 0) {
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "banip: loaded %ui persisted ban(s) from \"%V\"",
                      loaded, &ngx_http_banip_persist_path);
    }
}

/* ── postconfiguration ────────────────────────────────────────────────────── */

static ngx_int_t
ngx_http_banip_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t  *cmcf;
    ngx_http_handler_pt        *h;
    ngx_http_banip_main_conf_t *mcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_banip_handler;

    if (ngx_http_banip_persist_path.len != 0) {
        mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_banip_module);
        if (mcf == NULL || mcf->listener == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "banip: \"ban_ip_persist_file\" requires \"ban_ip_socket\" "
                "to also be configured");
            return NGX_ERROR;
        }
    }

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

    /* Only one worker runs the periodic save, or every worker would write
     * the same file at once.
     */
    if (ngx_http_banip_persist_path.len != 0 && ngx_process_slot == 0) {
        ngx_memzero(&ngx_http_banip_persist_event, sizeof(ngx_event_t));
        ngx_http_banip_persist_event.handler = ngx_http_banip_persist_handler;
        ngx_http_banip_persist_event.log = cycle->log;
        ngx_http_banip_persist_event.data = cycle;
        ngx_http_banip_persist_event.cancelable = 1;
        ngx_add_timer(&ngx_http_banip_persist_event, BANIP_PERSIST_INTERVAL_MS);
    }

    return NGX_OK;
}

static void
ngx_http_banip_exit_process(ngx_cycle_t *cycle)
{
    if (ngx_http_banip_persist_path.len == 0 || ngx_process_slot != 0) {
        return;
    }

    /* Last chance to flush anything that changed since the last periodic
     * save before this worker goes away.
     */
    ngx_http_banip_persist_save(cycle->log);
}

static void
ngx_http_banip_persist_handler(ngx_event_t *ev)
{
    ngx_cycle_t  *cycle;

    cycle = ev->data;

    ngx_http_banip_persist_save(cycle->log);

    if (ngx_exiting || ngx_terminate || ngx_quit) {
        return;   /* worker is shutting down: don't reschedule */
    }

    ngx_add_timer(ev, BANIP_PERSIST_INTERVAL_MS);
}

/* Snapshots the (non-expired) ban list to "<path>.tmp" and renames it over
 * <path>, so a reader (nginx starting up, or an operator) never sees a
 * partial write. The shm lock is held only long enough to copy entries into
 * a plain heap buffer — never across the actual file I/O.
 */
static void
ngx_http_banip_persist_save(ngx_log_t *log)
{
    u_char                 *buf, *p;
    size_t                  size;
    ngx_uint_t              count;
    time_t                  now;
    ngx_rbtree_node_t      *tree_node;
    ngx_http_banip_node_t  *found;
    FILE                   *f;
    u_char                  tmp_path[BANIP_PERSIST_PATH_MAX + sizeof(".tmp")];

    if (ngx_http_banip_persist_path.len == 0 || ngx_http_banip_shm == NULL) {
        return;
    }

    now = ngx_time();

    ngx_http_banip_lock(ngx_http_banip_shm);

    count = ngx_http_banip_shm->count;
    size = count * (BANIP_ENTRY_LEN + 1 + BANIP_TIME_MAX_LEN + 1);
    buf = (count != 0) ? ngx_alloc(size, log) : NULL;

    if (count != 0 && buf == NULL) {
        ngx_unlock(&ngx_http_banip_shm->lock);
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "banip: no memory to snapshot ban list for persisting");
        return;
    }

    p = buf;

    if (ngx_http_banip_shm->tree.root != &ngx_http_banip_shm->sentinel) {
        tree_node = ngx_rbtree_min(ngx_http_banip_shm->tree.root,
                                   &ngx_http_banip_shm->sentinel);
        while (tree_node != NULL) {
            found = ngx_rbtree_data(tree_node, ngx_http_banip_node_t, node);

            if (found->expires > now) {
                p = ngx_cpymem(p, found->ip, found->len);
                *p++ = ' ';
                p = ngx_sprintf(p, "%T", found->expires);
                *p++ = '\n';
            }

            tree_node = ngx_rbtree_next(&ngx_http_banip_shm->tree, tree_node);
        }
    }

    ngx_unlock(&ngx_http_banip_shm->lock);

    ngx_memcpy(tmp_path, ngx_http_banip_persist_path.data,
              ngx_http_banip_persist_path.len);
    ngx_memcpy(tmp_path + ngx_http_banip_persist_path.len, ".tmp",
              sizeof(".tmp"));   /* includes the NUL */

    f = fopen((char *) tmp_path, "wb");
    if (f == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "banip: failed to open \"%s\" for persisting bans",
                      tmp_path);
        if (buf != NULL) {
            ngx_free(buf);
        }
        return;
    }

    if (p != buf && fwrite(buf, 1, (size_t) (p - buf), f) != (size_t) (p - buf)) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "banip: short write while persisting bans to \"%s\"",
                      tmp_path);
        fclose(f);
        if (buf != NULL) {
            ngx_free(buf);
        }
        return;
    }

    fclose(f);
    if (buf != NULL) {
        ngx_free(buf);
    }

    if (rename((char *) tmp_path, (char *) ngx_http_banip_persist_path.data)
        != 0)
    {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "banip: failed to rename \"%s\" to \"%V\"",
                      tmp_path, &ngx_http_banip_persist_path);
    }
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

    /* A client (e.g. `printf ... | nc -U`) can close its end as soon as
     * it's read what it wants, racing our reply write and causing an
     * EPIPE that's expected, not an actual fault — log it at info instead
     * of error.
     */
    client->log_error = NGX_ERROR_IGNORE_ECONNRESET;

    client->data = context;
    client->read->handler = ngx_http_banip_client_handler;
    client->write->handler = ngx_http_banip_write_handler;
    if (ngx_add_event(client->read, NGX_READ_EVENT, 0) != NGX_OK) {
        ngx_http_banip_close_client(client);
    }
}

/*
 * Protocol (line-oriented; a connection may carry one command or a burst of
 * several, each answered in turn):
 *   +<ip>   ban
 *   -<ip>   unban
 *   list    dump all dynamic bans, one per line
 */
static void
ngx_http_banip_client_handler(ngx_event_t *ev)
{
    ngx_connection_t        *client;
    ngx_http_banip_client_t *context;
    ssize_t                  n;
    char                    *line, *nl;
    size_t                   avail;
    ngx_uint_t               got_data;

    client = ev->data;
    context = client->data;
    got_data = 0;

    /* A burst of commands written to the socket in quick succession can
     * arrive coalesced across one or more recv()s. Drain everything
     * currently queued — splitting on '\n' and running each complete
     * line as its own command as it's found, so unrelated commands (and
     * their IPs) never get spliced together — rather than reading once
     * and processing (or discarding) whatever didn't fit in one read.
     */
    for ( ;; ) {
        avail = sizeof(context->buffer) - 1 - context->length;
        if (avail == 0) {
            /* A single line has filled the whole buffer with no
             * terminator — stop reading and let it be rejected below (as
             * an oversized command) instead of growing forever.
             */
            break;
        }

        n = client->recv(client, (u_char *) context->buffer + context->length,
                         avail);
        if (n == NGX_AGAIN) {
            /* Nothing more available right now. */
            break;
        }

        if (n <= 0) {
            /* n == 0 (peer closed) or NGX_ERROR: nothing more is coming,
             * but (unlike plain NGX_AGAIN) there's no point waiting for
             * another read event either — respond to whatever we have
             * and close.
             */
            got_data = 1;
            break;
        }

        got_data = 1;
        context->length += (ngx_uint_t) n;
        context->buffer[context->length] = '\0';

        line = context->buffer;
        for ( ;; ) {
            nl = (char *) ngx_strlchr((u_char *) line,
                     (u_char *) context->buffer + context->length, '\n');
            if (nl == NULL) {
                break;
            }
            *nl = '\0';
            ngx_http_banip_handle_command(client, line, nl - line);
            line = nl + 1;
        }

        context->length = (ngx_uint_t) (context->buffer + context->length - line);
        if (context->length > 0) {
            ngx_memmove(context->buffer, line, context->length);
        }
    }

    if (!got_data) {
        /* Nothing new arrived and nothing was pending — a spurious wakeup;
         * wait for the next real read event instead of responding (with
         * an empty reply) and closing a connection the client isn't done
         * with yet.
         */
        return;
    }

    /* Whatever's left without a trailing newline still runs as a command,
     * same as before this connection could carry more than one: this is a
     * one-shot protocol where the client doesn't necessarily half-close
     * before reading its reply, so we can't hold out for a terminator
     * that may never come.
     */
    if (context->length > 0) {
        ngx_http_banip_handle_command(client, context->buffer, context->length);
        context->length = 0;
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
    char                  *ip;
    ngx_http_banip_node_t *node, *found;
    ngx_rbtree_node_t     *tree_node;
    size_t                  response_len;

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
        if (strlen(ip) == 0 || strlen(ip) >= BANIP_ENTRY_LEN) {
            (void) ngx_http_banip_reply(client, "ERR invalid ip\n");
            return;
        }

        ngx_http_banip_lock(ngx_http_banip_shm);

        found = ngx_http_banip_lookup(ngx_http_banip_shm,
                                     (u_char *) ip, strlen(ip));

        if (found != NULL) {
            ngx_http_banip_evict(ngx_http_banip_shm, found);
        }

        ngx_unlock(&ngx_http_banip_shm->lock);
        (void) ngx_http_banip_reply(client, "OK\n");

    } else if (ngx_strncmp(buf, "list", sizeof("list") - 1) == 0) {
        /* Snapshot the count, allocate, and walk the tree all under one
         * uninterrupted lock hold so the count can't change out from
         * under the buffer we sized for it — ngx_pnalloc() against the
         * connection's own pool is a pointer bump, not worth releasing
         * the shm lock for. Built into a scratch buffer and appended via
         * ngx_http_banip_set_response() so an earlier command's reply
         * (from the same burst on this connection) isn't clobbered.
         */
        u_char  *list_buf;
        size_t   list_len;

        ngx_http_banip_lock(ngx_http_banip_shm);

        response_len = ngx_http_banip_shm->count * BANIP_ENTRY_LEN;
        list_buf = (response_len != 0)
                       ? ngx_pnalloc(client->pool, response_len) : NULL;
        if (list_buf == NULL && response_len != 0) {
            ngx_unlock(&ngx_http_banip_shm->lock);
            (void) ngx_http_banip_reply(client, "ERR no memory\n");
            return;
        }
        list_len = 0;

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
                    ngx_memcpy(list_buf + list_len, found->ip, found->len);
                    list_len += found->len;
                    list_buf[list_len++] = '\n';
                }

                tree_node = next;
            }
        }

        ngx_unlock(&ngx_http_banip_shm->lock);

        (void) ngx_http_banip_set_response(client, list_buf, list_len);

    } else {
        (void) ngx_http_banip_reply(client, "ERR unknown command\n");
    }
}

/* Appends to (rather than replaces) the connection's pending response, since
 * a single connection may now answer a burst of several commands in turn.
 */
static ngx_int_t
ngx_http_banip_set_response(ngx_connection_t *client, const u_char *response,
    size_t length)
{
    ngx_http_banip_client_t  *context;
    u_char                    *buf;

    context = client->data;

    if (length == 0) {
        return NGX_OK;
    }

    buf = ngx_pnalloc(client->pool, context->response_len + length);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    if (context->response_len > 0) {
        ngx_memcpy(buf, context->response, context->response_len);
    }
    ngx_memcpy(buf + context->response_len, response, length);

    context->response = buf;
    context->response_len += length;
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
        return NGX_HTTP_TOO_MANY_REQUESTS;
    }

    ngx_unlock(&ngx_http_banip_shm->lock);
    return NGX_DECLINED;
}
