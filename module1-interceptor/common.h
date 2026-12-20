#ifndef COMMON_H
#define COMMON_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define MAX_DATA     4096
#define MAX_CHUNKS   16
#define SIG_MAX_LEN  32

enum dir_t {
    DIR_WRITE = 0,
    DIR_READ  = 1,
    DIR_CLOSE = 2
};

enum tls_lib {
    TLS_UNKNOWN   = 0,
    TLS_OPENSSL   = 1,
    TLS_GNUTLS    = 2,
    TLS_BORINGSSL = 3,
    TLS_GO        = 4
};

enum stat_idx {
    STAT_DROPPED = 0,
    STAT_READ_FAIL,
    STAT_NEXT_CONN,
    STAT_KERNEL_SIG_DROP,
    STAT_EVENTS_EMITTED,
    STAT_MAX
};

/* Shared in-kernel fast-path signature key/metadata (Stage-II WS0 fix) */
struct sig_key {
    char pattern[SIG_MAX_LEN];
};

struct sig_meta {
    __u32 threat_level;   /* 1=LOW, 2=MEDIUM, 3=CRITICAL */
    __u32 action;         /* 0=LOG_ONLY, 1=KERNEL_FLAG_OR_DROP */
    __u64 hit_count;
};

struct ssl_event {
    __u64 ts_ns;
    __u64 conn_id;
    __u64 ssl_ptr;
    __u32 pid;
    __u32 tid;
    __s32 fd;
    __u32 total_len;
    __u32 chunk;
    __u32 data_len;
    __u8  dir;
    __u8  tls_lib;
    __u8  pad[6];
    char  comm[16];
    __u8  data[MAX_DATA];
};

#endif
