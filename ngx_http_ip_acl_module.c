/*
 * ngx_http_ip_acl_module.c
 *
 * NGINX dynamic module (C) — checks IP addresses against one or more named
 * lists, with dynamic runtime control.
 *
 * Lists (http{} block):
 *   ip_acl_socket <path>;                    — Unix socket for runtime control
 *   ip_acl_list <name> [<persist_file>];      — declare a named list, one per
 *                                               directive, optionally persisted
 *                                               to disk
 *
 * Using a list in a server/location block:
 *   ip_acl_use <name> deny;         — blacklist: 429 if the client IP IS in
 *                                     <name>
 *   ip_acl_use <name> deny <code>;  — same, but responds with <code> instead
 *                                     of 429 (e.g. deny 444; to just drop the
 *                                     connection); <code> is optional
 *   ip_acl_use <name> allow;        — whitelist: 403 if the client IP is NOT
 *                                     in <name>
 *
 *   Several ip_acl_use directives may be combined in the same block. Any
 *   deny-list match blocks the request; if at least one allow-list is
 *   configured, the client must match at least one of them. A location
 *   without any ip_acl_use inherits its server's rules.
 *
 * Socket protocol (line-based, one or more commands per connection):
 *   +<list>,<ip>   add <ip> to <list> (expires after 1h; re-adding an IP
 *                  already in <list> refreshes its expiry)
 *   -<list>,<ip>   remove <ip> from <list>
 *   list <list>    dump <list>'s current entries (one IP per line)
 *
 * All named lists share one nginx shared-memory zone so every worker process
 * sees every change instantly, each list holding its own red-black tree and
 * spinlock. Expired entries are evicted lazily — on lookup, and while walking
 * a tree for `list <name>` — rather than by a background sweep.
 *
 * Persistence to disk (optional, per list):
 *   ip_acl_list <name> <persist_file>;
 *
 *   Worker 0 snapshots each list with a configured persist file to disk every
 *   IP_ACL_PERSIST_INTERVAL_MS, and once more on that worker's shutdown. Each
 *   file is written to "<path>.tmp" and renamed into place so a reader never
 *   sees a partial write. On startup, each file (if any) is loaded back into
 *   its list before the first request is served.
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

#include "ngx_http_ip_acl_store.h"

/* ── tunables ────────────────────────────────────────────────────────────── */

#define IP_ACL_MAX_LISTS     32     /* max number of ip_acl_list declarations */
#define IP_ACL_SHM_NAME      "ip_acl_shm"

/* Shared-memory zone size: a fixed base for the slab allocator's own
 * metadata plus the per-list shm structs, and a fixed budget per declared
 * list for its dynamic entries.
 */
#define IP_ACL_SHM_SIZE_BASE       (64 * 1024)
#define IP_ACL_SHM_SIZE_PER_LIST   (128 * 1024)

#define IP_ACL_TTL_SEC       3600   /* dynamic entries auto-expire after 1 hour */

#define IP_ACL_PERSIST_INTERVAL_MS  60000   /* periodic save cadence: 60s     */
#define IP_ACL_PERSIST_PATH_MAX     460     /* leaves room for a stack ".tmp" buffer */
#define IP_ACL_TIME_MAX_LEN         20      /* digits in a 64-bit time_t, generously */

/* How long a control connection may sit idle, or with half a line sent,
 * before it's dropped.
 */
#define IP_ACL_CLIENT_TIMEOUT_MS    5000

/* client->buffer sizing: '+'/'-' + list name + ',' + ip + "\r\n" + NUL */
#define IP_ACL_CMD_OVERHEAD  6

/* ngx_spinlock() arguments: value stored in the lock while held, and the
 * number of busy-spin iterations attempted before sched_yield().
 */
#define IP_ACL_SPINLOCK_VALUE  1
#define IP_ACL_SPINLOCK_SPINS  2048

#define ngx_http_ip_acl_lock(list) \
    ngx_spinlock(&(list)->lock, IP_ACL_SPINLOCK_VALUE, IP_ACL_SPINLOCK_SPINS)

/* Sends a string literal as the client response; sizeof(text) - 1 keeps the
 * byte count in sync with the literal so it can never drift out of step.
 */
#define ngx_http_ip_acl_reply(client, text) \
    ngx_http_ip_acl_set_response((client), (const u_char *) (text), \
                                 sizeof(text) - 1)

typedef struct {
    char        buffer[IP_ACL_ENTRY_LEN + IP_ACL_LIST_NAME_LEN + IP_ACL_CMD_OVERHEAD];
    ngx_uint_t  length;
    u_char     *response;
    size_t      response_len;
    size_t      response_sent;
} ngx_http_ip_acl_client_t;

/* Top-level shared state, allocated from the NGINX slab pool. The slab pool
 * itself is stored at the start of the shared-memory zone and is managed by
 * nginx; this struct (and each list's tree nodes) is allocated from that
 * pool so it does not collide with the allocator's own metadata.
 */
typedef struct {
    ngx_uint_t                  nlists;
    ngx_http_ip_acl_list_shm_t   lists[IP_ACL_MAX_LISTS];
} ngx_http_ip_acl_shm_t;

static ngx_http_ip_acl_shm_t  *ngx_http_ip_acl_shm;   /* pointer to shared state */
static ngx_slab_pool_t        *ngx_http_ip_acl_slab_pool;
static ngx_event_t            ngx_http_ip_acl_persist_event;

/* Finds a declared list by name in shared memory (used by the socket
 * protocol, which addresses lists by name rather than by index).
 */
static ngx_http_ip_acl_list_shm_t *
ngx_http_ip_acl_find_list(const u_char *name, size_t len)
{
    ngx_uint_t  i;

    if (ngx_http_ip_acl_shm == NULL) {
        return NULL;
    }

    for (i = 0; i < ngx_http_ip_acl_shm->nlists; i++) {
        if (ngx_http_ip_acl_shm->lists[i].name_len == len
            && ngx_memcmp(ngx_http_ip_acl_shm->lists[i].name, name, len) == 0)
        {
            return &ngx_http_ip_acl_shm->lists[i];
        }
    }

    return NULL;
}

/* ── main (http-block) config ─────────────────────────────────────────────── */

typedef struct {
    ngx_str_t              socket_path;
    ngx_shm_zone_t        *shm_zone;
    ngx_listening_t       *listener;
    ngx_str_t              list_names[IP_ACL_MAX_LISTS];
    ngx_str_t              persist_paths[IP_ACL_MAX_LISTS];
    ngx_uint_t             nlists;
} ngx_http_ip_acl_main_conf_t;

/* Cached at the end of postconfiguration. Needed by the shm zone's init
 * callback, which nginx invokes from ngx_init_cycle() before it repoints the
 * global ngx_cycle at the cycle being initialized — so that global can't be
 * used to look the main conf back up at that point.
 */
static ngx_http_ip_acl_main_conf_t  *ngx_http_ip_acl_mcf;

/* ── per-location config ──────────────────────────────────────────────────── */

typedef struct {
    ngx_uint_t  list_index;
    ngx_flag_t  is_allow;
    ngx_uint_t  deny_status;   /* only meaningful when is_allow == 0 */
} ngx_http_ip_acl_rule_t;

typedef struct {
    ngx_array_t  *rules;   /* of ngx_http_ip_acl_rule_t; NULL means "inherit" */
} ngx_http_ip_acl_loc_conf_t;

/* ── forward declarations ─────────────────────────────────────────────────── */

static ngx_int_t  ngx_http_ip_acl_handler(ngx_http_request_t *r);
static void       *ngx_http_ip_acl_create_main_conf(ngx_conf_t *cf);
static void       *ngx_http_ip_acl_create_loc_conf(ngx_conf_t *cf);
static char       *ngx_http_ip_acl_merge_loc_conf(ngx_conf_t *cf, void *parent,
                       void *child);
static ngx_int_t  ngx_http_ip_acl_postconfiguration(ngx_conf_t *cf);
static char      *ngx_http_ip_acl_set_socket(ngx_conf_t *cf,
                      ngx_command_t *cmd, void *conf);
static char      *ngx_http_ip_acl_add_list(ngx_conf_t *cf,
                      ngx_command_t *cmd, void *conf);
static char      *ngx_http_ip_acl_use(ngx_conf_t *cf,
                      ngx_command_t *cmd, void *conf);
static ngx_int_t  ngx_http_ip_acl_init_zone(ngx_shm_zone_t *shm_zone,
                      void *data);
static void       ngx_http_ip_acl_load_list(ngx_http_ip_acl_list_shm_t *list,
                      ngx_slab_pool_t *shpool, ngx_str_t *path, ngx_log_t *log);
static ngx_int_t  ngx_http_ip_acl_init_module(ngx_cycle_t *cycle);
static ngx_int_t  ngx_http_ip_acl_init_process(ngx_cycle_t *cycle);
static void      ngx_http_ip_acl_exit_process(ngx_cycle_t *cycle);
static void       ngx_http_ip_acl_persist_handler(ngx_event_t *ev);
static void       ngx_http_ip_acl_persist_save(ngx_log_t *log);
static void       ngx_http_ip_acl_persist_save_list(ngx_http_ip_acl_list_shm_t *list,
                      ngx_str_t *path, ngx_log_t *log);
static void       ngx_http_ip_acl_init_connection(ngx_connection_t *client);
static void       ngx_http_ip_acl_client_handler(ngx_event_t *ev);
static void       ngx_http_ip_acl_write_handler(ngx_event_t *ev);
static void       ngx_http_ip_acl_close_client(ngx_connection_t *client);
static void       ngx_http_ip_acl_handle_command(ngx_connection_t *client, char *buf,
                      size_t length);
static ngx_int_t  ngx_http_ip_acl_set_response(ngx_connection_t *client,
                      const u_char *response, size_t length);

/* ── directives ───────────────────────────────────────────────────────────── */

static ngx_command_t  ngx_http_ip_acl_commands[] = {

    { ngx_string("ip_acl_socket"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_ip_acl_set_socket,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("ip_acl_list"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE12,
      ngx_http_ip_acl_add_list,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("ip_acl_use"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
                          | NGX_CONF_TAKE23,
      ngx_http_ip_acl_use,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};

/* ── module context ───────────────────────────────────────────────────────── */

static ngx_http_module_t  ngx_http_ip_acl_module_ctx = {
    NULL,                                /* preconfiguration   */
    ngx_http_ip_acl_postconfiguration,    /* postconfiguration  */
    ngx_http_ip_acl_create_main_conf,     /* create main conf   */
    NULL,                                /* init main conf     */
    NULL,                                /* create srv conf    */
    NULL,                                /* merge srv conf     */
    ngx_http_ip_acl_create_loc_conf,      /* create loc conf    */
    ngx_http_ip_acl_merge_loc_conf        /* merge loc conf     */
};

/* ── module definition ────────────────────────────────────────────────────── */

ngx_module_t  ngx_http_ip_acl_module = {
    NGX_MODULE_V1,
    &ngx_http_ip_acl_module_ctx,
    ngx_http_ip_acl_commands,
    NGX_HTTP_MODULE,
    NULL,                                /* init master        */
    ngx_http_ip_acl_init_module,          /* init module        */
    ngx_http_ip_acl_init_process,         /* init process       */
    NULL,                                /* init thread        */
    NULL,                                /* exit thread        */
    ngx_http_ip_acl_exit_process,         /* exit process       */
    NULL,                                /* exit master        */
    NGX_MODULE_V1_PADDING
};

/* ════════════════════════════════════════════════════════════════════════════
 * Config callbacks
 * ════════════════════════════════════════════════════════════════════════════ */

static void *
ngx_http_ip_acl_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_ip_acl_main_conf_t  *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_ip_acl_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }
    ngx_str_null(&mcf->socket_path);
    mcf->shm_zone = NULL;
    mcf->listener = NULL;
    mcf->nlists = 0;
    return mcf;
}

static void *
ngx_http_ip_acl_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_ip_acl_loc_conf_t  *lcf;

    lcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_ip_acl_loc_conf_t));
    if (lcf == NULL) {
        return NULL;
    }
    /* lcf->rules == NULL means "not set here" — merge inherits the parent's */
    return lcf;
}

static char *
ngx_http_ip_acl_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_ip_acl_loc_conf_t  *prev = parent;
    ngx_http_ip_acl_loc_conf_t  *conf = child;

    if (conf->rules == NULL) {
        conf->rules = prev->rules;
    }

    return NGX_CONF_OK;
}

/* ── ip_acl_socket directive ──────────────────────────────────────────────── */

static char *
ngx_http_ip_acl_set_socket(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_ip_acl_main_conf_t  *mcf = conf;
    ngx_str_t                   *value;
    ngx_listening_t             *listener;
    struct sockaddr_un          *addr;

    value = cf->args->elts;
    if (mcf->listener != NULL) {
        return "is duplicate";
    }

    if (value[1].len >= sizeof(addr->sun_path)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: socket path is too long");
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
    listener->handler = ngx_http_ip_acl_init_connection;
    listener->logp = cf->log;
    listener->pool_size = NGX_DEFAULT_POOL_SIZE;
    mcf->listener = listener;

    /* The shared-memory zone itself is created in postconfiguration, once
     * every "ip_acl_list" directive (which may appear before or after this
     * one) has been parsed and its final count is known.
     */

    return NGX_CONF_OK;
}

/* ── ip_acl_list directive ────────────────────────────────────────────────── */

static char *
ngx_http_ip_acl_add_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_ip_acl_main_conf_t  *mcf = conf;
    ngx_str_t                   *value;
    ngx_uint_t                    i;

    value = cf->args->elts;

    if (mcf->nlists >= IP_ACL_MAX_LISTS) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: too many \"ip_acl_list\" declarations "
                           "(max %d)", IP_ACL_MAX_LISTS);
        return NGX_CONF_ERROR;
    }

    if (value[1].len == 0 || value[1].len >= IP_ACL_LIST_NAME_LEN) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: list name \"%V\" is invalid (must be "
                           "1-%d characters)", &value[1],
                           IP_ACL_LIST_NAME_LEN - 1);
        return NGX_CONF_ERROR;
    }

    for (i = 0; i < mcf->nlists; i++) {
        if (mcf->list_names[i].len == value[1].len
            && ngx_strncmp(mcf->list_names[i].data, value[1].data,
                           value[1].len) == 0)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "ip_acl: duplicate list \"%V\"", &value[1]);
            return NGX_CONF_ERROR;
        }
    }

    if (cf->args->nelts == 3) {
        if (value[2].len >= IP_ACL_PERSIST_PATH_MAX) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "ip_acl: persist file path is too long");
            return NGX_CONF_ERROR;
        }
        /* cf->args elements are NUL-terminated in place by the config
         * tokenizer, so this can be used directly as a C string later
         * (fopen/rename).
         */
        mcf->persist_paths[mcf->nlists] = value[2];
    }

    mcf->list_names[mcf->nlists] = value[1];
    mcf->nlists++;

    return NGX_CONF_OK;
}

/* ── ip_acl_use directive ─────────────────────────────────────────────────── */

static char *
ngx_http_ip_acl_use(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_ip_acl_loc_conf_t   *lcf = conf;
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_str_t                   *value;
    ngx_http_ip_acl_rule_t       *rule;
    ngx_uint_t                    i, index;
    ngx_flag_t                    is_allow;
    ngx_uint_t                    deny_status;
    ngx_int_t                     code;

    value = cf->args->elts;
    deny_status = NGX_HTTP_TOO_MANY_REQUESTS;

    if (ngx_strcmp(value[2].data, "deny") == 0) {
        is_allow = 0;

    } else if (ngx_strcmp(value[2].data, "allow") == 0) {
        is_allow = 1;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: \"ip_acl_use\" mode must be \"allow\" or "
                           "\"deny\", got \"%V\"", &value[2]);
        return NGX_CONF_ERROR;
    }

    if (cf->args->nelts == 4) {
        if (is_allow) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "ip_acl: \"allow\" does not take a status "
                               "code");
            return NGX_CONF_ERROR;
        }

        code = ngx_atoi(value[3].data, value[3].len);
        if (code == NGX_ERROR || code > 999) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "ip_acl: invalid status code \"%V\"",
                               &value[3]);
            return NGX_CONF_ERROR;
        }
        deny_status = (ngx_uint_t) code;
    }

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_ip_acl_module);

    index = IP_ACL_MAX_LISTS;
    for (i = 0; i < mcf->nlists; i++) {
        if (mcf->list_names[i].len == value[1].len
            && ngx_strncmp(mcf->list_names[i].data, value[1].data,
                           value[1].len) == 0)
        {
            index = i;
            break;
        }
    }

    if (index == IP_ACL_MAX_LISTS) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: unknown list \"%V\" — declare it with "
                           "\"ip_acl_list\" before this directive",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    if (lcf->rules == NULL) {
        lcf->rules = ngx_array_create(cf->pool, 2,
                                      sizeof(ngx_http_ip_acl_rule_t));
        if (lcf->rules == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    rule = ngx_array_push(lcf->rules);
    if (rule == NULL) {
        return NGX_CONF_ERROR;
    }

    rule->list_index = index;
    rule->is_allow = is_allow;
    rule->deny_status = deny_status;

    return NGX_CONF_OK;
}

/* ── shared-memory zone init (called once per nginx start/reload) ─────────── */

static ngx_int_t
ngx_http_ip_acl_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_slab_pool_t             *shpool;
    ngx_http_ip_acl_shm_t        *shm;
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_uint_t                    i;

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    mcf = ngx_http_ip_acl_mcf;

    if (data) {
        shm = data;
    } else {
        shm = ngx_slab_alloc(shpool, sizeof(ngx_http_ip_acl_shm_t));
        if (shm == NULL) {
            return NGX_ERROR;
        }

        ngx_memzero(shm, sizeof(ngx_http_ip_acl_shm_t));
        shm->nlists = mcf->nlists;

        for (i = 0; i < mcf->nlists; i++) {
            ngx_http_ip_acl_list_init(&shm->lists[i]);
            ngx_memcpy(shm->lists[i].name, mcf->list_names[i].data,
                      mcf->list_names[i].len);
            shm->lists[i].name_len = mcf->list_names[i].len;

            if (mcf->persist_paths[i].len != 0) {
                ngx_http_ip_acl_load_list(&shm->lists[i], shpool,
                                        &mcf->persist_paths[i],
                                        shm_zone->shm.log);
            }
        }
    }

    shm_zone->data          = shm;
    ngx_http_ip_acl_shm      = shm;
    ngx_http_ip_acl_slab_pool = shpool;
    return NGX_OK;
}

/* Reads a persisted list (if the file exists) back into a freshly
 * allocated tree. Runs once, in the master process, before any worker
 * forks — so no locking is needed here. Lines are "<ip> <expires>\n";
 * malformed lines and already-expired entries are skipped. A read failure or
 * a corrupt line is logged and treated as "nothing more to load" rather than
 * failing nginx startup.
 */
static void
ngx_http_ip_acl_load_list(ngx_http_ip_acl_list_shm_t *list,
    ngx_slab_pool_t *shpool, ngx_str_t *path, ngx_log_t *log)
{
    FILE                   *f;
    char                    line[IP_ACL_ENTRY_LEN + IP_ACL_TIME_MAX_LEN + 2];
    char                   *sep;
    size_t                  len;
    time_t                  expires, now;
    ngx_uint_t              loaded;
    ngx_http_ip_acl_node_t  *node;

    f = fopen((char *) path->data, "r");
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
        if (len == 0 || len >= IP_ACL_ENTRY_LEN) {
            continue;
        }

        expires = (time_t) atol(sep + 1);
        if (expires <= now) {
            continue;   /* stale entry from before a restart — drop it */
        }

        node = ngx_http_ip_acl_insert(list, shpool, (u_char *) line, len,
                                      expires);
        if (node == NULL) {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "ip_acl: shared memory exhausted while loading "
                          "\"%V\", stopping early (%ui entries loaded)",
                          path, loaded);
            break;
        }

        loaded++;
    }

    fclose(f);

    if (loaded > 0) {
        ngx_log_error(NGX_LOG_NOTICE, log, 0,
                      "ip_acl: loaded %ui persisted entr%s into \"%*s\" from "
                      "\"%V\"", loaded, loaded == 1 ? "y" : "ies",
                      list->name_len, list->name, path);
    }
}

/* ── postconfiguration ────────────────────────────────────────────────────── */

static ngx_int_t
ngx_http_ip_acl_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_core_main_conf_t   *cmcf;
    ngx_http_handler_pt         *h;
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_shm_zone_t              *shm_zone;
    size_t                        shm_size;
    ngx_str_t                     shm_name;
    uint32_t                      names_crc;
    ngx_uint_t                    i;

    cmcf =ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_ip_acl_handler;

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_ip_acl_module);
    ngx_http_ip_acl_mcf = mcf;

    if (mcf->listener != NULL && mcf->nlists == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: \"ip_acl_socket\" is configured but no "
                           "\"ip_acl_list\" was declared");
        return NGX_ERROR;
    }

    if (mcf->nlists > 0 && mcf->listener == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "ip_acl: \"ip_acl_list\" requires \"ip_acl_socket\" "
                           "to also be configured");
        return NGX_ERROR;
    }

    if (mcf->listener == NULL) {
        return NGX_OK;   /* module not in use */
    }

    /* Sized for the slab allocator's own metadata plus the per-list shm
     * structs, plus a fixed budget per declared list for its dynamic
     * entries.
     */
    shm_size = IP_ACL_SHM_SIZE_BASE
             + (size_t) mcf->nlists * IP_ACL_SHM_SIZE_PER_LIST;

    /* On reload nginx hands a zone with the same name and size back to
     * init_zone as-is, lists and all — and rules address lists by index. So
     * the zone name carries a checksum of the declared names, in order: a
     * renamed or reordered list gets a fresh zone (reloaded from the persist
     * files) instead of rules silently pointing at another list's old tree.
     */
    ngx_crc32_init(names_crc);
    for (i = 0; i < mcf->nlists; i++) {
        /* + 1: the token's terminating NUL, as a separator */
        ngx_crc32_update(&names_crc, mcf->list_names[i].data,
                         mcf->list_names[i].len + 1);
    }
    ngx_crc32_final(names_crc);

    shm_name.data = ngx_pnalloc(cf->pool, sizeof(IP_ACL_SHM_NAME "_") + 8);
    if (shm_name.data == NULL) {
        return NGX_ERROR;
    }
    shm_name.len = ngx_sprintf(shm_name.data, IP_ACL_SHM_NAME "_%08xD",
                               names_crc)
                   - shm_name.data;

    shm_zone = ngx_shared_memory_add(cf, &shm_name, shm_size,
                   &ngx_http_ip_acl_module);
    if (shm_zone == NULL) {
        return NGX_ERROR;
    }

    shm_zone->init = ngx_http_ip_acl_init_zone;
    shm_zone->data = NULL;
    mcf->shm_zone  = shm_zone;

    return NGX_OK;
}

/* ════════════════════════════════════════════════════════════════════════════
 * Process lifecycle
 * ════════════════════════════════════════════════════════════════════════════ */

/* nginx creates every Unix-socket listener world-writable (0666), which
 * would let any local user edit the lists — add itself to a whitelist, say.
 * Runs in the master right after the listening sockets are opened; narrow
 * the control socket down to its owner and group. The owner is the user
 * nginx was started as; the group is the master's (root) unless the
 * socket's directory is setgid, in which case the socket inherits the
 * directory's group — that's how an operator group (ipctl) gets
 * access without root.
 */
static ngx_int_t
ngx_http_ip_acl_init_module(ngx_cycle_t *cycle)
{
    ngx_http_ip_acl_main_conf_t  *mcf;

    mcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_ip_acl_module);
    if (mcf == NULL || mcf->socket_path.len == 0 || ngx_test_config) {
        return NGX_OK;   /* "nginx -t" doesn't leave the socket file around */
    }

    /* A failed init_module makes nginx exit — master included, on a reload —
     * so a failure here is only logged.
     */
    if (chmod((char *) mcf->socket_path.data,
              S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP) == -1)
    {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "ip_acl: chmod() \"%V\" failed", &mcf->socket_path);
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_ip_acl_init_process(ngx_cycle_t *cycle)
{
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_uint_t                    i, has_persist;

    mcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_ip_acl_module);
    if (mcf == NULL || mcf->socket_path.len == 0) {
        return NGX_OK;   /* no socket configured — module not in use */
    }

    /* Wire up the shm pointer for this worker. */
    if (mcf->shm_zone && mcf->shm_zone->data) {
        ngx_http_ip_acl_shm = mcf->shm_zone->data;
        ngx_http_ip_acl_slab_pool = (ngx_slab_pool_t *) mcf->shm_zone->shm.addr;
    }

    has_persist = 0;
    for (i = 0; i < mcf->nlists; i++) {
        if (mcf->persist_paths[i].len != 0) {
            has_persist = 1;
            break;
        }
    }

    /* Only one worker runs the periodic save, or every worker would write
     * the same files at once. ngx_worker (the worker's number) rather than
     * ngx_process_slot: after a reload the new workers are spawned while the
     * old ones still hold the low slots, so none of them would get slot 0.
     */
    if (has_persist && ngx_worker == 0) {
        ngx_memzero(&ngx_http_ip_acl_persist_event, sizeof(ngx_event_t));
        ngx_http_ip_acl_persist_event.handler = ngx_http_ip_acl_persist_handler;
        ngx_http_ip_acl_persist_event.log = cycle->log;
        ngx_http_ip_acl_persist_event.data = cycle;
        ngx_http_ip_acl_persist_event.cancelable = 1;
        ngx_add_timer(&ngx_http_ip_acl_persist_event, IP_ACL_PERSIST_INTERVAL_MS);
    }

    return NGX_OK;
}

static void
ngx_http_ip_acl_exit_process(ngx_cycle_t *cycle)
{
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_uint_t                    i, has_persist;

    if (ngx_worker != 0) {
        return;
    }

    mcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_ip_acl_module);
    if (mcf == NULL) {
        return;
    }

    has_persist = 0;
    for (i = 0; i < mcf->nlists; i++) {
        if (mcf->persist_paths[i].len != 0) {
            has_persist = 1;
            break;
        }
    }

    if (!has_persist) {
        return;
    }

    /* Last chance to flush anything that changed since the last periodic
     * save before this worker goes away.
     */
    ngx_http_ip_acl_persist_save(cycle->log);
}

static void
ngx_http_ip_acl_persist_handler(ngx_event_t *ev)
{
    ngx_cycle_t  *cycle;

    cycle = ev->data;

    ngx_http_ip_acl_persist_save(cycle->log);

    if (ngx_exiting || ngx_terminate || ngx_quit) {
        return;   /* worker is shutting down: don't reschedule */
    }

    ngx_add_timer(ev, IP_ACL_PERSIST_INTERVAL_MS);
}

static void
ngx_http_ip_acl_persist_save(ngx_log_t *log)
{
    ngx_http_ip_acl_main_conf_t  *mcf;
    ngx_uint_t                    i;

    if (ngx_http_ip_acl_shm == NULL) {
        return;
    }

    mcf = ngx_http_ip_acl_mcf;
    if (mcf == NULL) {
        return;
    }

    for (i = 0; i < ngx_http_ip_acl_shm->nlists && i < mcf->nlists; i++) {
        if (mcf->persist_paths[i].len == 0) {
            continue;
        }
        ngx_http_ip_acl_persist_save_list(&ngx_http_ip_acl_shm->lists[i],
                                        &mcf->persist_paths[i], log);
    }
}

/* Snapshots a list's (non-expired) entries to "<path>.tmp" and renames it
 * over <path>, so a reader (nginx starting up, or an operator) never sees a
 * partial write. The list's lock is held only long enough to copy entries
 * into a plain heap buffer — never across the actual file I/O.
 */
static void
ngx_http_ip_acl_persist_save_list(ngx_http_ip_acl_list_shm_t *list,
    ngx_str_t *path, ngx_log_t *log)
{
    u_char                 *buf, *p;
    size_t                  size;
    ngx_uint_t              count;
    time_t                  now;
    ngx_rbtree_node_t      *tree_node;
    ngx_http_ip_acl_node_t  *found;
    FILE                   *f;
    u_char                  tmp_path[IP_ACL_PERSIST_PATH_MAX + sizeof(".tmp")];

    now = ngx_time();

    ngx_http_ip_acl_lock(list);

    count = list->count;
    size = count * (IP_ACL_ENTRY_LEN + 1 + IP_ACL_TIME_MAX_LEN + 1);
    buf = (count != 0) ? ngx_alloc(size, log) : NULL;

    if (count != 0 && buf == NULL) {
        ngx_unlock(&list->lock);
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "ip_acl: no memory to snapshot list \"%*s\" for "
                      "persisting", list->name_len, list->name);
        return;
    }

    p = buf;

    if (list->tree.root != &list->sentinel) {
        tree_node = ngx_rbtree_min(list->tree.root, &list->sentinel);
        while (tree_node != NULL) {
            found = ngx_rbtree_data(tree_node, ngx_http_ip_acl_node_t, node);

            if (found->expires > now) {
                p = ngx_cpymem(p, found->ip, found->len);
                *p++ = ' ';
                p = ngx_sprintf(p, "%T", found->expires);
                *p++ = '\n';
            }

            tree_node = ngx_rbtree_next(&list->tree, tree_node);
        }
    }

    ngx_unlock(&list->lock);

    ngx_memcpy(tmp_path, path->data, path->len);
    ngx_memcpy(tmp_path + path->len, ".tmp", sizeof(".tmp"));   /* incl. NUL */

    f = fopen((char *) tmp_path, "wb");
    if (f == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "ip_acl: failed to open \"%s\" for persisting list "
                      "entries", tmp_path);
        if (buf != NULL) {
            ngx_free(buf);
        }
        return;
    }

    if (p != buf && fwrite(buf, 1, (size_t) (p - buf), f) != (size_t) (p - buf)) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "ip_acl: short write while persisting list entries to "
                      "\"%s\"", tmp_path);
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

    if (rename((char *) tmp_path, (char *) path->data) != 0) {
        ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                      "ip_acl: failed to rename \"%s\" to \"%V\"",
                      tmp_path, path);
    }
}

/* ════════════════════════════════════════════════════════════════════════════
 * Unix socket event handlers
 * ════════════════════════════════════════════════════════════════════════════ */

static void
ngx_http_ip_acl_init_connection(ngx_connection_t *client)
{
    ngx_http_ip_acl_client_t  *context;

    context = ngx_pcalloc(client->pool, sizeof(ngx_http_ip_acl_client_t));
    if (context == NULL) {
        ngx_http_ip_acl_close_client(client);
        return;
    }

    /* A client (e.g. `printf ... | nc -U`) can close its end as soon as
     * it's read what it wants, racing our reply write and causing an
     * EPIPE that's expected, not an actual fault — log it at info instead
     * of error.
     */
    client->log_error = NGX_ERROR_IGNORE_ECONNRESET;

    client->data = context;
    client->read->handler = ngx_http_ip_acl_client_handler;
    client->write->handler = ngx_http_ip_acl_write_handler;
    if (ngx_add_event(client->read, NGX_READ_EVENT, 0) != NGX_OK) {
        ngx_http_ip_acl_close_client(client);
        return;
    }

    ngx_add_timer(client->read, IP_ACL_CLIENT_TIMEOUT_MS);
}

/*
 * Protocol (line-oriented; a connection may carry one command or a burst of
 * several, each answered in turn):
 *   +<list>,<ip>   add
 *   -<list>,<ip>   remove
 *   list <list>    dump a list's dynamic entries, one per line
 */
static void
ngx_http_ip_acl_client_handler(ngx_event_t *ev)
{
    ngx_connection_t        *client;
    ngx_http_ip_acl_client_t *context;
    ssize_t                  n;
    char                    *line, *nl;
    size_t                   avail;
    ngx_uint_t               got_data, eof;

    client = ev->data;
    context = client->data;
    got_data = 0;
    eof = 0;

    if (ev->timedout) {
        /* The client went quiet mid-line (or never sent anything). */
        ngx_http_ip_acl_close_client(client);
        return;
    }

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

        if (n == NGX_ERROR) {
            /* The connection broke; a pending fragment may be cut short. */
            ngx_http_ip_acl_close_client(client);
            return;
        }

        if (n == 0) {
            /* Peer closed its end: nothing more is coming, so respond to
             * whatever we have and close.
             */
            eof = 1;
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
            ngx_http_ip_acl_handle_command(client, line, nl - line);
            line = nl + 1;
        }

        context->length = (ngx_uint_t) (context->buffer + context->length - line);
        if (context->length > 0) {
            ngx_memmove(context->buffer, line, context->length);
        }
    }

    if (!eof && avail != 0) {
        /* Stopped on NGX_AGAIN. */

        if (!got_data) {
            /* Nothing new arrived — a spurious wakeup; wait for the next
             * real read event instead of responding (with an empty reply)
             * and closing a connection the client isn't done with yet.
             */
            return;
        }

        if (context->length > 0) {
            /* The buffer ends mid-line: the rest of that command is still
             * on its way (a burst written in several chunks). Running the
             * fragment now could act on a truncated IP — "10.0.0.1" out of
             * "10.0.0.123" — so wait for the newline or EOF, but not
             * forever.
             */
            ngx_add_timer(client->read, IP_ACL_CLIENT_TIMEOUT_MS);
            return;
        }
    }

    /* At EOF (or with the buffer full), whatever's left without a trailing
     * newline still runs as a command: the client is done sending, so the
     * line is complete as far as it's ever going to be.
     */
    if (context->length > 0) {
        ngx_http_ip_acl_handle_command(client, context->buffer, context->length);
        context->length = 0;
    }

    ngx_http_ip_acl_write_handler(client->write);
}

static void
ngx_http_ip_acl_write_handler(ngx_event_t *ev)
{
    ngx_connection_t       *client;
    ngx_http_ip_acl_client_t *context;
    ssize_t                 n;

    client = ev->data;
    context = client->data;

    while (context->response_sent < context->response_len) {
        n = client->send(client, context->response + context->response_sent,
                         context->response_len - context->response_sent);
        if (n == NGX_AGAIN) {
            /* The read timeout guards against a stalled sender, not a
             * reader that's slow to take a long reply.
             */
            if (client->read->timer_set) {
                ngx_del_timer(client->read);
            }

            if (!client->write->active
                && ngx_add_event(client->write, NGX_WRITE_EVENT, 0) != NGX_OK)
            {
                ngx_http_ip_acl_close_client(client);
            }
            return;
        }

        if (n == NGX_ERROR || n == 0) {
            ngx_http_ip_acl_close_client(client);
            return;
        }

        context->response_sent += (size_t) n;
    }

    ngx_http_ip_acl_close_client(client);
}

static void
ngx_http_ip_acl_close_client(ngx_connection_t *client)
{
    ngx_pool_t  *pool;

    client->destroyed = 1;
    pool = client->pool;
    ngx_close_connection(client);
    ngx_destroy_pool(pool);
}

static void
ngx_http_ip_acl_handle_command(ngx_connection_t *client, char *buf, size_t n)
{
    char                       *ip, *comma;
    size_t                       list_name_len, ip_len;
    ngx_http_ip_acl_node_t      *node, *found;
    ngx_http_ip_acl_list_shm_t  *list;
    size_t                       response_len;
    ngx_uint_t                   i, attempt;

    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        n--;
    }
    buf[n] = '\0';

    if (ngx_http_ip_acl_shm == NULL) {
        (void) ngx_http_ip_acl_reply(client, "ERR no shared memory\n");
        return;
    }

    if (buf[0] == '+' || buf[0] == '-') {
        comma = strchr(buf + 1, ',');
        if (comma == NULL) {
            (void) ngx_http_ip_acl_reply(client,
                       "ERR expected +<list>,<ip> or -<list>,<ip>\n");
            return;
        }

        list_name_len = (size_t) (comma - (buf + 1));
        ip = comma + 1;
        ip_len = strlen(ip);

        if (list_name_len == 0 || list_name_len >= IP_ACL_LIST_NAME_LEN) {
            (void) ngx_http_ip_acl_reply(client, "ERR invalid list name\n");
            return;
        }

        if (ip_len == 0 || ip_len >= IP_ACL_ENTRY_LEN) {
            (void) ngx_http_ip_acl_reply(client, "ERR invalid ip\n");
            return;
        }

        list = ngx_http_ip_acl_find_list((u_char *) (buf + 1), list_name_len);
        if (list == NULL) {
            (void) ngx_http_ip_acl_reply(client, "ERR unknown list\n");
            return;
        }

        if (buf[0] == '+') {
            /* Expired entries are only evicted lazily, so the zone can be
             * full of ones nobody has looked up since. If the insert finds
             * no room, sweep them out of every list (they all share the
             * zone) and try once more.
             */
            for (attempt = 0; /* void */; attempt++) {
                ngx_http_ip_acl_lock(list);

                node = ngx_http_ip_acl_lookup(list, ngx_http_ip_acl_slab_pool,
                                              (u_char *) ip, ip_len,
                                              ngx_time());

                if (node != NULL) {
                    /* already in the list: re-adding refreshes the expiry */
                    node->expires = ngx_time() + IP_ACL_TTL_SEC;

                } else {
                    node = ngx_http_ip_acl_insert(list,
                                                  ngx_http_ip_acl_slab_pool,
                                                  (u_char *) ip, ip_len,
                                                  ngx_time() + IP_ACL_TTL_SEC);
                }

                ngx_unlock(&list->lock);

                if (node != NULL || attempt == 1) {
                    break;
                }

                for (i = 0; i < ngx_http_ip_acl_shm->nlists; i++) {
                    ngx_http_ip_acl_lock(&ngx_http_ip_acl_shm->lists[i]);
                    ngx_http_ip_acl_expire(&ngx_http_ip_acl_shm->lists[i],
                                           ngx_http_ip_acl_slab_pool,
                                           ngx_time());
                    ngx_unlock(&ngx_http_ip_acl_shm->lists[i].lock);
                }
            }

            if (node == NULL) {
                (void) ngx_http_ip_acl_reply(client, "ERR no memory\n");
                return;
            }

            (void) ngx_http_ip_acl_reply(client, "OK\n");

        } else {
            ngx_http_ip_acl_lock(list);

            found = ngx_http_ip_acl_lookup(list, ngx_http_ip_acl_slab_pool,
                                           (u_char *) ip, ip_len, ngx_time());

            if (found != NULL) {
                ngx_http_ip_acl_evict(list, ngx_http_ip_acl_slab_pool, found);
            }

            ngx_unlock(&list->lock);
            (void) ngx_http_ip_acl_reply(client, "OK\n");
        }

    } else if (n > 5 && ngx_strncmp(buf, "list ", 5) == 0) {
        /* Snapshot the count, allocate, and walk the tree all under one
         * uninterrupted lock hold so the count can't change out from
         * under the buffer we sized for it — ngx_pnalloc() against the
         * connection's own pool is a pointer bump, not worth releasing
         * the lock for. Built into a scratch buffer and appended via
         * ngx_http_ip_acl_set_response() so an earlier command's reply
         * (from the same burst on this connection) isn't clobbered.
         */
        u_char  *list_buf;
        size_t   list_len;

        list = ngx_http_ip_acl_find_list((u_char *) (buf + 5), n - 5);
        if (list == NULL) {
            (void) ngx_http_ip_acl_reply(client, "ERR unknown list\n");
            return;
        }

        ngx_http_ip_acl_lock(list);

        response_len = list->count * IP_ACL_ENTRY_LEN;
        list_buf = (response_len != 0)
                       ? ngx_pnalloc(client->pool, response_len) : NULL;
        if (list_buf == NULL && response_len != 0) {
            ngx_unlock(&list->lock);
            (void) ngx_http_ip_acl_reply(client, "ERR no memory\n");
            return;
        }
        list_len = 0;

        if (list->tree.root != &list->sentinel) {
            ngx_rbtree_node_t  *tree_node, *next;
            time_t               now = ngx_time();

            tree_node = ngx_rbtree_min(list->tree.root, &list->sentinel);
            while (tree_node != NULL) {
                found = ngx_rbtree_data(tree_node, ngx_http_ip_acl_node_t, node);
                next = ngx_rbtree_next(&list->tree, tree_node);

                if (found->expires <= now) {
                    ngx_http_ip_acl_evict(list, ngx_http_ip_acl_slab_pool,
                                          found);
                } else {
                    ngx_memcpy(list_buf + list_len, found->ip, found->len);
                    list_len += found->len;
                    list_buf[list_len++] = '\n';
                }

                tree_node = next;
            }
        }

        ngx_unlock(&list->lock);

        (void) ngx_http_ip_acl_set_response(client, list_buf, list_len);

    } else {
        (void) ngx_http_ip_acl_reply(client, "ERR unknown command\n");
    }
}

/* Appends to (rather than replaces) the connection's pending response, since
 * a single connection may now answer a burst of several commands in turn.
 */
static ngx_int_t
ngx_http_ip_acl_set_response(ngx_connection_t *client, const u_char *response,
    size_t length)
{
    ngx_http_ip_acl_client_t  *context;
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
ngx_http_ip_acl_handler(ngx_http_request_t *r)
{
    ngx_http_ip_acl_loc_conf_t  *lcf;
    ngx_http_ip_acl_rule_t      *rules;
    ngx_http_ip_acl_list_shm_t  *list;
    ngx_http_ip_acl_node_t      *found;
    ngx_str_t                    client_addr;
    ngx_uint_t                   i, any_allow, matched_allow;

    if (ngx_http_ip_acl_shm == NULL) {
        return NGX_DECLINED;
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_ip_acl_module);
    if (lcf == NULL || lcf->rules == NULL || lcf->rules->nelts == 0) {
        return NGX_DECLINED;
    }

    client_addr = r->connection->addr_text;
    rules = lcf->rules->elts;
    any_allow = 0;
    matched_allow = 0;

    for (i = 0; i < lcf->rules->nelts; i++) {
        list = &ngx_http_ip_acl_shm->lists[rules[i].list_index];

        ngx_http_ip_acl_lock(list);
        found = (list->count != 0)
                    ? ngx_http_ip_acl_lookup(list, ngx_http_ip_acl_slab_pool,
                                             client_addr.data, client_addr.len,
                                             ngx_time())
                    : NULL;
        ngx_unlock(&list->lock);

        if (rules[i].is_allow) {
            any_allow = 1;
            if (found != NULL) {
                matched_allow = 1;
            }

        } else if (found != NULL) {
            ngx_log_debug4(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "ip_acl: %V blocked by deny-list \"%*s\" (status %ui)",
                           &client_addr, list->name_len, list->name,
                           rules[i].deny_status);
            return rules[i].deny_status;
        }
    }

    if (any_allow && !matched_allow) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "ip_acl: %V not present in any allow-list",
                       &client_addr);
        return NGX_HTTP_FORBIDDEN;
    }

    return NGX_DECLINED;
}
