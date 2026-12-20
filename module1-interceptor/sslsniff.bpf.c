#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct call_args {
    __u64 ssl;
    __u64 buf;
    __u64 lenp;
    __u64 num;
    __u32 dir;
    __u32 ex;
    __u8  tls_lib;
    __u8  pad[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, struct call_args);
} active_calls SEC(".maps");

/* Key includes tls_lib so pointers from different TLS libs in one PID never collide */
struct conn_key {
    __u32 pid;
    __u8  tls_lib;
    __u8  pad[3];
    __u64 ssl;
};

struct conn_info {
    __u64 conn_id;
    __s32 fd;
    __s32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conn_key);
    __type(value, struct conn_info);
} conns SEC(".maps");

/* In-kernel fast-path signature map (shared layout from common.h) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct sig_key);
    __type(value, struct sig_meta);
} malicious_signatures SEC(".maps");

static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

/*
 * Fast-path prefix lookup against malicious_signatures map.
 * Scans up to SIG_MAX_LEN - 1 bytes starting at buf. Deep substring & semantic
 * inspection happens asynchronously in Layer 4 userspace.
 */
static __always_inline int inspect_kernel_signature(const void *buf, __u32 len)
{
    if (!buf || len < 4)
        return 0;

    struct sig_key key;
    __builtin_memset(&key, 0, sizeof(key));

    __u32 read_len = len;
    if (read_len > (SIG_MAX_LEN - 1))
        read_len = SIG_MAX_LEN - 1;
    /* Verifier-friendly positive bound */
    if (read_len == 0)
        return 0;

    if (bpf_probe_read_user(key.pattern, read_len, buf) != 0)
        return 0;

    struct sig_meta *meta = bpf_map_lookup_elem(&malicious_signatures, &key);
    if (meta) {
        __sync_fetch_and_add(&meta->hit_count, 1);
        bump(STAT_KERNEL_SIG_DROP);
        if (meta->action == 1) {
#ifdef BPF_SIGNAL_ENFORCEMENT
            bpf_send_signal(9 /* SIGKILL */);
#endif
            return -1;
        }
    }
    return 0;
}

static __always_inline struct conn_info *get_conn(__u32 pid, __u8 tls_lib, __u64 ssl)
{
    struct conn_key k = { .pid = pid, .tls_lib = tls_lib, .ssl = ssl };
    struct conn_info *ci = bpf_map_lookup_elem(&conns, &k);
    if (ci)
        return ci;

    __u32 idx = STAT_NEXT_CONN;
    __u64 *ctr = bpf_map_lookup_elem(&stats, &idx);
    if (!ctr)
        return NULL;

    struct conn_info fresh = {
        .conn_id = __sync_fetch_and_add(ctr, 1) + 1,
        .fd = -1
    };
    bpf_map_update_elem(&conns, &k, &fresh, BPF_NOEXIST);
    return bpf_map_lookup_elem(&conns, &k);
}

static __always_inline void emit(__u64 ssl, const void *buf, __u32 total,
                                 __u8 dir, __u8 tls_lib)
{
    if (!buf || total == 0)
        return;

    __u64 id = bpf_get_current_pid_tgid();
    struct conn_info *ci = get_conn(id >> 32, tls_lib, ssl);
    __u64 conn_id = ci ? ci->conn_id : 0;
    __s32 fd      = ci ? ci->fd : -1;

    #pragma unroll
    for (int i = 0; i < MAX_CHUNKS; i++) {
        __u32 off = i * MAX_DATA;
        if (off >= total)
            break;

        __u32 n = total - off;
        /* Fixed Stage-II bounds clamp (replaces n &= 4095 which dropped byte 4096) */
        if (n > MAX_DATA)
            n = MAX_DATA;
        if (n == 0)
            break;

        struct ssl_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (!e) {
            bump(STAT_DROPPED);
            return;
        }
        e->ts_ns     = bpf_ktime_get_ns();
        e->conn_id   = conn_id;
        e->ssl_ptr   = ssl;
        e->pid       = id >> 32;
        e->tid       = (__u32)id;
        e->fd        = fd;
        e->total_len = total;
        e->chunk     = i;
        e->dir       = dir;
        e->tls_lib   = tls_lib;
        __builtin_memset(e->pad, 0, sizeof(e->pad));
        bpf_get_current_comm(&e->comm, sizeof(e->comm));

        if (bpf_probe_read_user(e->data, n, (const char *)buf + off)) {
            bpf_ringbuf_discard(e, 0);
            bump(STAT_READ_FAIL);
            return;
        }
        e->data_len = n;
        bpf_ringbuf_submit(e, 0);
        bump(STAT_EVENTS_EMITTED);
    }
}

static __always_inline int enter(void *ssl, const void *buf, __u64 num,
                                 __u64 lenp, __u32 dir, __u32 ex, __u8 tls_lib)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct call_args a = {
        .ssl = (__u64)ssl,
        .buf = (__u64)buf,
        .lenp = lenp,
        .num = num,
        .dir = dir,
        .ex = ex,
        .tls_lib = tls_lib
    };
    bpf_map_update_elem(&active_calls, &id, &a, BPF_ANY);
    return 0;
}

static __always_inline int leave(int ret)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct call_args *a = bpf_map_lookup_elem(&active_calls, &id);
    if (!a)
        return 0;

    __u32 len = 0;
    if (a->ex) {
        if (ret == 1 && a->lenp) {
            __u64 done = 0;
            bpf_probe_read_user(&done, sizeof(done), (void *)a->lenp);
            len = done > (1u << 30) ? (1u << 30) : (__u32)done;
        }
    } else if (ret > 0) {
        len = (__u32)ret;
    }

    if (len)
        emit(a->ssl, (const void *)a->buf, len, (__u8)a->dir, a->tls_lib);

    bpf_map_delete_elem(&active_calls, &id);
    return 0;
}

static __always_inline void emit_close(__u64 ssl, __u8 tls_lib)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct conn_key k = { .pid = id >> 32, .tls_lib = tls_lib, .ssl = ssl };
    struct conn_info *ci = bpf_map_lookup_elem(&conns, &k);
    if (!ci)
        return;

    struct ssl_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        __builtin_memset(e, 0, __builtin_offsetof(struct ssl_event, data));
        e->ts_ns   = bpf_ktime_get_ns();
        e->conn_id = ci->conn_id;
        e->ssl_ptr = ssl;
        e->pid     = id >> 32;
        e->tid     = (__u32)id;
        e->fd      = ci->fd;
        e->dir     = DIR_CLOSE;
        e->tls_lib = tls_lib;
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        bpf_ringbuf_submit(e, 0);
    } else {
        bump(STAT_DROPPED);
    }
    bpf_map_delete_elem(&conns, &k);
}

/* ========================================================================= */
/* 1. OpenSSL (libssl.so.3 / libssl.so.1.1)                                  */
/* ========================================================================= */
SEC("uprobe")
int BPF_KPROBE(ssl_write_enter, void *ssl, const void *buf, int num)
{
    if (num > 0)
        inspect_kernel_signature(buf, (__u32)num);
    return enter(ssl, buf, (__u64)(num > 0 ? num : 0), 0, DIR_WRITE, 0, TLS_OPENSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(ssl_write_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(ssl_read_enter, void *ssl, void *buf, int num)
{
    return enter(ssl, buf, (__u64)(num > 0 ? num : 0), 0, DIR_READ, 0, TLS_OPENSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(ssl_read_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(ssl_write_ex_enter, void *ssl, const void *buf, size_t num, size_t *written)
{
    inspect_kernel_signature(buf, (__u32)num);
    return enter(ssl, buf, num, (__u64)written, DIR_WRITE, 1, TLS_OPENSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(ssl_write_ex_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(ssl_read_ex_enter, void *ssl, void *buf, size_t num, size_t *readbytes)
{
    return enter(ssl, buf, num, (__u64)readbytes, DIR_READ, 1, TLS_OPENSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(ssl_read_ex_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(ssl_set_fd_enter, void *ssl, int fd)
{
    struct conn_info *ci = get_conn(bpf_get_current_pid_tgid() >> 32, TLS_OPENSSL, (__u64)ssl);
    if (ci)
        ci->fd = fd;
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(ssl_free_enter, void *ssl)
{
    emit_close((__u64)ssl, TLS_OPENSSL);
    return 0;
}

/* ========================================================================= */
/* 2. GnuTLS (libgnutls.so.30)                                               */
/* ssize_t gnutls_record_send(gnutls_session_t, const void *data, size_t sz) */
/* ssize_t gnutls_record_recv(gnutls_session_t, void *data, size_t sz)       */
/* ========================================================================= */
SEC("uprobe")
int BPF_KPROBE(gnutls_send_enter, void *session, const void *data, size_t data_size)
{
    if (data_size > 0)
        inspect_kernel_signature(data, (__u32)data_size);
    return enter(session, data, data_size, 0, DIR_WRITE, 0, TLS_GNUTLS);
}
SEC("uretprobe")
int BPF_KRETPROBE(gnutls_send_leave, long ret) { return leave((int)(ret > 0 ? ret : 0)); }

SEC("uprobe")
int BPF_KPROBE(gnutls_recv_enter, void *session, void *data, size_t data_size)
{
    return enter(session, data, data_size, 0, DIR_READ, 0, TLS_GNUTLS);
}
SEC("uretprobe")
int BPF_KRETPROBE(gnutls_recv_leave, long ret) { return leave((int)(ret > 0 ? ret : 0)); }

SEC("uprobe")
int BPF_KPROBE(gnutls_deinit_enter, void *session)
{
    emit_close((__u64)session, TLS_GNUTLS);
    return 0;
}

/* ========================================================================= */
/* 3. BoringSSL (statically linked in Chromium / gRPC / Envoy)               */
/* ========================================================================= */
SEC("uprobe")
int BPF_KPROBE(boringssl_write_enter, void *ssl, const void *buf, int num)
{
    if (num > 0)
        inspect_kernel_signature(buf, (__u32)num);
    return enter(ssl, buf, (__u64)(num > 0 ? num : 0), 0, DIR_WRITE, 0, TLS_BORINGSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(boringssl_write_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(boringssl_read_enter, void *ssl, void *buf, int num)
{
    return enter(ssl, buf, (__u64)(num > 0 ? num : 0), 0, DIR_READ, 0, TLS_BORINGSSL);
}
SEC("uretprobe")
int BPF_KRETPROBE(boringssl_read_leave, int ret) { return leave(ret); }

SEC("uprobe")
int BPF_KPROBE(boringssl_free_enter, void *ssl)
{
    emit_close((__u64)ssl, TLS_BORINGSSL);
    return 0;
}

/* ========================================================================= */
/* 4. Go crypto/tls: (*Conn).Write(b []byte) (int, error)                    */
/*                   (*Conn).Read(b []byte) (int, error)                     */
/* Supports Go >= 1.17 register ABI on x86_64 (ax=conn, bx=ptr, cx=len).     */
/* Note: Read return uses a uprobe placed at RET offsets (safer than         */
/* uretprobe across goroutine stack growth/shrink).                          */
/* ========================================================================= */
#if defined(__TARGET_ARCH_x86)
SEC("uprobe")
int go_tls_write_reg(struct pt_regs *ctx)
{
    void *conn = (void *)ctx->ax;
    const void *buf = (const void *)ctx->bx;
    __u64 len = (__u64)ctx->cx;
    if (len > 0 && len <= (1u << 24)) {
        inspect_kernel_signature(buf, (__u32)len);
        emit((__u64)conn, buf, (__u32)len, DIR_WRITE, TLS_GO);
    }
    return 0;
}

SEC("uprobe")
int go_tls_read_reg_enter(struct pt_regs *ctx)
{
    void *conn = (void *)ctx->ax;
    void *buf = (void *)ctx->bx;
    __u64 len = (__u64)ctx->cx;
    return enter(conn, buf, len, 0, DIR_READ, 0, TLS_GO);
}

SEC("uprobe")
int go_tls_read_reg_ret(struct pt_regs *ctx)
{
    long n = (long)ctx->ax;
    if (n <= 0 || n > (1 << 24))
        return leave(0);
    return leave((int)n);
}
#else
/* Non-x86 fallback stubs (arm64 Go regabi uses x0=conn, x1=ptr, x2=len) */
SEC("uprobe")
int go_tls_write_reg(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_arm64)
    void *conn = (void *)ctx->regs[0];
    const void *buf = (const void *)ctx->regs[1];
    __u64 len = (__u64)ctx->regs[2];
    if (len > 0 && len <= (1u << 24)) {
        inspect_kernel_signature(buf, (__u32)len);
        emit((__u64)conn, buf, (__u32)len, DIR_WRITE, TLS_GO);
    }
#else
    (void)ctx;
#endif
    return 0;
}

SEC("uprobe")
int go_tls_read_reg_enter(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_arm64)
    return enter((void *)ctx->regs[0], (void *)ctx->regs[1],
                 (__u64)ctx->regs[2], 0, DIR_READ, 0, TLS_GO);
#else
    (void)ctx;
    return 0;
#endif
}

SEC("uprobe")
int go_tls_read_reg_ret(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_arm64)
    long n = (long)ctx->regs[0];
    if (n <= 0 || n > (1 << 24))
        return leave(0);
    return leave((int)n);
#else
    (void)ctx;
    return 0;
#endif
}
#endif
