#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "common.h"
#include "sslsniff.skel.h"

static volatile sig_atomic_t stop;
static void on_signal(int s) { (void)s; stop = 1; }

static int libbpf_log(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
    return lvl == LIBBPF_DEBUG ? 0 : vfprintf(stderr, fmt, ap);
}

static const char *tls_lib_name(__u8 lib)
{
    switch (lib) {
    case TLS_OPENSSL:   return "openssl";
    case TLS_GNUTLS:    return "gnutls";
    case TLS_BORINGSSL: return "boringssl";
    case TLS_GO:        return "go_tls";
    default:            return "unknown";
    }
}

static void print_json_str(const unsigned char *p, size_t n)
{
    putchar('"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p[i];
        switch (c) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (c < 0x20 || c >= 0x7f) printf("\\u%04x", c);
            else putchar(c);
        }
    }
    putchar('"');
}

static int handle_event(void *ctx, void *data, size_t size)
{
    (void)ctx;
    static const char *dir_name[] = { "write", "read", "close" };
    const struct ssl_event *e = data;
    size_t hdr = offsetof(struct ssl_event, data);
    if (size < hdr) return 0;

    size_t n = e->data_len;
    if (n > size - hdr) n = size - hdr;

    printf("{\"ts_ns\":%llu,\"conn_id\":%llu,\"pid\":%u,\"tid\":%u,"
           "\"comm\":\"%.16s\",\"ssl\":\"0x%llx\",\"fd\":%d,\"dir\":\"%s\","
           "\"tls_lib\":\"%s\",\"total_len\":%u,\"chunk\":%u,\"data\":",
           (unsigned long long)e->ts_ns, (unsigned long long)e->conn_id,
           e->pid, e->tid, e->comm, (unsigned long long)e->ssl_ptr, e->fd,
           e->dir < 3 ? dir_name[e->dir] : "?",
           tls_lib_name(e->tls_lib), e->total_len, e->chunk);
    print_json_str(e->data, n);
    puts("}");
    return 0;
}

struct hook_spec {
    const char *func;
    bool ret;
    struct bpf_program *prog;
};

static int attach_library_hooks(const char *label, const char *path, int target_pid,
                                  struct hook_spec *hooks, int nh,
                                  struct bpf_link **links, int *link_idx, int max_links)
{
    if (!path || access(path, R_OK) != 0) {
        fprintf(stderr, "sslsniff: [%s] skipped (not found: %s)\n", label, path ? path : "(null)");
        return 0;
    }

    int attached = 0;
    for (int i = 0; i < nh && *link_idx < max_links; i++) {
        LIBBPF_OPTS(bpf_uprobe_opts, opts,
                    .func_name = hooks[i].func,
                    .retprobe = hooks[i].ret);
        struct bpf_link *lnk = bpf_program__attach_uprobe_opts(
            hooks[i].prog, target_pid, path, 0, &opts);
        if (!lnk) {
            fprintf(stderr, "sslsniff: [%s] warn: cannot attach %s%s in %s: %s\n",
                    label, hooks[i].func, hooks[i].ret ? " (ret)" : "", path, strerror(errno));
            continue;
        }
        links[(*link_idx)++] = lnk;
        attached++;
    }
    fprintf(stderr, "sslsniff: [%s] attached %d/%d hooks to %s (pid=%d)\n",
            label, attached, nh, path, target_pid);
    return attached;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options] [openssl_lib_path] [target_pid]\n"
        "Options:\n"
        "  --openssl <path>      OpenSSL libssl.so path (default auto-detected)\n"
        "  --gnutls <path>       GnuTLS libgnutls.so path (default auto-detected)\n"
        "  --boringssl <path>    BoringSSL binary/library path (Chromium, gRPC, Envoy)\n"
        "  --go-bin <path>       Go binary path using crypto/tls (register ABI)\n"
        "  --go-read-ret <hex>   Optional ELF offset for Go (*Conn).Read RET uprobe\n"
        "  --pid <pid>           Filter to PID (-1 for system-wide, default -1)\n"
        "  --help                Show this help\n", prog);
}

int main(int argc, char **argv)
{
    const char *openssl_paths[] = {
        "/lib/x86_64-linux-gnu/libssl.so.3",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
        "/lib/aarch64-linux-gnu/libssl.so.3",
        "/lib/x86_64-linux-gnu/libssl.so.1.1",
        NULL
    };
    const char *gnutls_paths[] = {
        "/lib/x86_64-linux-gnu/libgnutls.so.30",
        "/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
        "/lib/aarch64-linux-gnu/libgnutls.so.30",
        NULL
    };

    const char *openssl_lib = NULL;
    const char *gnutls_lib = NULL;
    const char *boringssl_lib = NULL;
    const char *go_bin = NULL;
    unsigned long go_read_ret_off = 0;
    int target_pid = -1;

    static struct option long_opts[] = {
        { "openssl",     required_argument, 0, 'o' },
        { "gnutls",      required_argument, 0, 'g' },
        { "boringssl",   required_argument, 0, 'b' },
        { "go-bin",      required_argument, 0, 'G' },
        { "go-read-ret", required_argument, 0, 'r' },
        { "pid",         required_argument, 0, 'p' },
        { "help",        no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "o:g:b:G:r:p:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'o': openssl_lib = optarg; break;
        case 'g': gnutls_lib = optarg; break;
        case 'b': boringssl_lib = optarg; break;
        case 'G': go_bin = optarg; break;
        case 'r': go_read_ret_off = strtoul(optarg, NULL, 16); break;
        case 'p': target_pid = atoi(optarg); break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    /* Backwards-compatible positional args: sslsniff [libssl_path] [pid] */
    if (optind < argc && !openssl_lib) openssl_lib = argv[optind++];
    if (optind < argc) target_pid = atoi(argv[optind++]);

    if (!openssl_lib) {
        for (int i = 0; openssl_paths[i]; i++) {
            if (access(openssl_paths[i], R_OK) == 0) {
                openssl_lib = openssl_paths[i];
                break;
            }
        }
    }
    if (!gnutls_lib) {
        for (int i = 0; gnutls_paths[i]; i++) {
            if (access(gnutls_paths[i], R_OK) == 0) {
                gnutls_lib = gnutls_paths[i];
                break;
            }
        }
    }

    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rl);
    libbpf_set_print(libbpf_log);
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    struct sslsniff_bpf *skel = sslsniff_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "sslsniff: failed to open/load BPF object\n");
        return 1;
    }

    /* Populate shared in-kernel signature map (matches common.h struct sig_meta) */
    int sig_map_fd = bpf_map__fd(skel->maps.malicious_signatures);
    if (sig_map_fd >= 0) {
        static const struct {
            const char *sig;
            __u32 threat_level;
            __u32 action;
        } default_sigs[] = {
            { "/etc/shadow", 3, 1 },
            { "/etc/passwd", 3, 1 },
            { "%00",         2, 1 },
            { "|id|",        3, 1 },
            { "evil.com",    3, 1 },
            { "sudo rm -rf", 3, 1 },
            { "pbpaste",     2, 1 },
            { "bash -i",     3, 1 }
        };
        for (size_t s = 0; s < sizeof(default_sigs)/sizeof(default_sigs[0]); s++) {
            struct sig_key sk;
            memset(&sk, 0, sizeof(sk));
            strncpy(sk.pattern, default_sigs[s].sig, sizeof(sk.pattern) - 1);
            struct sig_meta sm = {
                .threat_level = default_sigs[s].threat_level,
                .action       = default_sigs[s].action,
                .hit_count    = 0
            };
            bpf_map_update_elem(sig_map_fd, &sk, &sm, BPF_ANY);
        }
        fprintf(stderr, "sslsniff: initialized in-kernel signature map (%zu rules)\n",
                sizeof(default_sigs)/sizeof(default_sigs[0]));
    }

    struct bpf_link *links[64] = { 0 };
    int link_idx = 0;
    int total_attached = 0;

    /* 1. OpenSSL */
    struct hook_spec openssl_hooks[] = {
        { "SSL_write",    false, skel->progs.ssl_write_enter    },
        { "SSL_write",    true,  skel->progs.ssl_write_leave    },
        { "SSL_read",     false, skel->progs.ssl_read_enter     },
        { "SSL_read",     true,  skel->progs.ssl_read_leave     },
        { "SSL_write_ex", false, skel->progs.ssl_write_ex_enter },
        { "SSL_write_ex", true,  skel->progs.ssl_write_ex_leave },
        { "SSL_read_ex",  false, skel->progs.ssl_read_ex_enter  },
        { "SSL_read_ex",  true,  skel->progs.ssl_read_ex_leave  },
        { "SSL_set_fd",   false, skel->progs.ssl_set_fd_enter   },
        { "SSL_free",     false, skel->progs.ssl_free_enter     },
    };
    total_attached += attach_library_hooks(
        "openssl", openssl_lib, target_pid,
        openssl_hooks, sizeof(openssl_hooks)/sizeof(openssl_hooks[0]),
        links, &link_idx, 64);

    /* 2. GnuTLS */
    struct hook_spec gnutls_hooks[] = {
        { "gnutls_record_send", false, skel->progs.gnutls_send_enter   },
        { "gnutls_record_send", true,  skel->progs.gnutls_send_leave   },
        { "gnutls_record_recv", false, skel->progs.gnutls_recv_enter   },
        { "gnutls_record_recv", true,  skel->progs.gnutls_recv_leave   },
        { "gnutls_deinit",      false, skel->progs.gnutls_deinit_enter },
    };
    total_attached += attach_library_hooks(
        "gnutls", gnutls_lib, target_pid,
        gnutls_hooks, sizeof(gnutls_hooks)/sizeof(gnutls_hooks[0]),
        links, &link_idx, 64);

    /* 3. BoringSSL */
    if (boringssl_lib) {
        struct hook_spec boring_hooks[] = {
            { "SSL_write", false, skel->progs.boringssl_write_enter },
            { "SSL_write", true,  skel->progs.boringssl_write_leave },
            { "SSL_read",  false, skel->progs.boringssl_read_enter  },
            { "SSL_read",  true,  skel->progs.boringssl_read_leave  },
            { "SSL_free",  false, skel->progs.boringssl_free_enter  },
        };
        total_attached += attach_library_hooks(
            "boringssl", boringssl_lib, target_pid,
            boring_hooks, sizeof(boring_hooks)/sizeof(boring_hooks[0]),
            links, &link_idx, 64);
    }

    /* 4. Go crypto/tls */
    if (go_bin) {
        struct hook_spec go_hooks[] = {
            { "crypto/tls.(*Conn).Write", false, skel->progs.go_tls_write_reg      },
            { "crypto/tls.(*Conn).Read",  false, skel->progs.go_tls_read_reg_enter },
        };
        total_attached += attach_library_hooks(
            "go_tls", go_bin, target_pid,
            go_hooks, sizeof(go_hooks)/sizeof(go_hooks[0]),
            links, &link_idx, 64);

        if (go_read_ret_off > 0 && link_idx < 64) {
            struct bpf_link *ret_lnk = bpf_program__attach_uprobe(
                skel->progs.go_tls_read_reg_ret, false, target_pid, go_bin, go_read_ret_off);
            if (ret_lnk) {
                links[link_idx++] = ret_lnk;
                total_attached++;
                fprintf(stderr, "sslsniff: [go_tls] attached Read RET uprobe at offset 0x%lx\n", go_read_ret_off);
            } else {
                fprintf(stderr, "sslsniff: [go_tls] warn: cannot attach Read RET at 0x%lx: %s\n",
                        go_read_ret_off, strerror(errno));
            }
        }
    }

    if (!total_attached) {
        fprintf(stderr, "sslsniff: no hooks attached to any TLS library\n");
        sslsniff_bpf__destroy(skel);
        return 1;
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
                                              handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "sslsniff: ring buffer setup failed\n");
        for (int i = 0; i < link_idx; i++) bpf_link__destroy(links[i]);
        sslsniff_bpf__destroy(skel);
        return 1;
    }

    fprintf(stderr, "sslsniff: active (%d total hooks attached)\n", total_attached);
    while (!stop) {
        int err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) break;
        if (err < 0) { fprintf(stderr, "poll error %d\n", err); break; }
    }
    ring_buffer__consume(rb);

    __u64 dropped = 0, readfail = 0, sigdrops = 0, emitted = 0;
    int sfd = bpf_map__fd(skel->maps.stats);
    __u32 k = STAT_DROPPED;         bpf_map_lookup_elem(sfd, &k, &dropped);
    k = STAT_READ_FAIL;             bpf_map_lookup_elem(sfd, &k, &readfail);
    k = STAT_KERNEL_SIG_DROP;       bpf_map_lookup_elem(sfd, &k, &sigdrops);
    k = STAT_EVENTS_EMITTED;        bpf_map_lookup_elem(sfd, &k, &emitted);
    fprintf(stderr, "sslsniff: emitted=%llu dropped=%llu read_fail=%llu in_kernel_sig_drops=%llu\n",
            (unsigned long long)emitted, (unsigned long long)dropped,
            (unsigned long long)readfail, (unsigned long long)sigdrops);

    ring_buffer__free(rb);
    for (int i = 0; i < link_idx; i++) if (links[i]) bpf_link__destroy(links[i]);
    sslsniff_bpf__destroy(skel);
    return 0;
}
