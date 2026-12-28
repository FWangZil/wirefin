// SPDX-License-Identifier: Apache-2.0
// Wirefin Linux CO-RE eBPF uprobe programs for TLS key extraction.
//
// Compilable without pre-generated vmlinux.h:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c wirefin_tls.bpf.c -o wirefin_tls.bpf.o
//   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -c wirefin_tls.bpf.c -o wirefin_tls.bpf.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

#ifndef NULL
#define NULL ((void *)0)
#endif

/* BPF map types */
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27

/* BPF map update flags */
#define BPF_ANY 0

/* Stack kind tags emitted in keylog_event_t.stack_kind */
#define STACK_UNKNOWN 0
#define STACK_OPENSSL 1
#define STACK_BORINGSSL 2
#define STACK_GO_TLS 3

/* Fixed ABI sizes (must match crates/wirefin-ebpf/src/keylog.rs) */
#define KEYLOG_LABEL_MAX 40
#define KEYLOG_RANDOM_LEN 32
#define KEYLOG_SECRET_MAX 64
#define KEYLOG_COMM_LEN 16

/* Minimal BTF-style map definition helper */
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

/* Minimal architecture-specific pt_regs for register extraction */
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long rbp;
    unsigned long rbx;
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long rax;
    unsigned long rcx;
    unsigned long rdx;
    unsigned long rsi;
    unsigned long rdi;
    unsigned long orig_rax;
    unsigned long rip;
    unsigned long cs;
    unsigned long eflags;
    unsigned long rsp;
    unsigned long ss;
};
#define PT_REGS_PARM1(x) ((x)->rdi)
#define PT_REGS_PARM2(x) ((x)->rsi)
#define PT_REGS_PARM3(x) ((x)->rdx)
#define PT_REGS_PARM4(x) ((x)->rcx)
/* Go 1.18+ register ABI on x86_64:
 *   func (c *Config) writeKeyLog(label string, clientRandom, secret []byte) error
 *   RAX=c, RBX=label.ptr, RCX=label.len,
 *   RDI=random.ptr, RSI=random.len, R8=random.cap,
 *   R9=secret.ptr, R10=secret.len, R11=secret.cap
 */
#define GO_REG_LABEL_PTR(x) ((x)->rbx)
#define GO_REG_LABEL_LEN(x) ((x)->rcx)
#define GO_REG_RANDOM_PTR(x) ((x)->rdi)
#define GO_REG_RANDOM_LEN(x) ((x)->rsi)
#define GO_REG_SECRET_PTR(x) ((x)->r9)
#define GO_REG_SECRET_LEN(x) ((x)->r10)
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#define PT_REGS_PARM1(x) ((x)->regs[0])
#define PT_REGS_PARM2(x) ((x)->regs[1])
#define PT_REGS_PARM3(x) ((x)->regs[2])
#define PT_REGS_PARM4(x) ((x)->regs[3])
#define GO_REG_LABEL_PTR(x) ((x)->regs[1])
#define GO_REG_LABEL_LEN(x) ((x)->regs[2])
#define GO_REG_RANDOM_PTR(x) ((x)->regs[3])
#define GO_REG_RANDOM_LEN(x) ((x)->regs[4])
#define GO_REG_SECRET_PTR(x) ((x)->regs[6])
#define GO_REG_SECRET_LEN(x) ((x)->regs[7])
#else
#error "Unsupported target architecture: define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif

/* BPF helper declarations */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long (*bpf_probe_read_user)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_user_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)114;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;

/* Keylog ring-buffer event (164 bytes, naturally aligned) */
struct keylog_event_t {
    __u32 pid;
    __u32 uid;
    __u8 label_len;
    __u8 random_len;
    __u8 secret_len;
    __u8 stack_kind;
    char label[KEYLOG_LABEL_MAX];
    __u8 client_random[KEYLOG_RANDOM_LEN];
    __u8 secret[KEYLOG_SECRET_MAX];
    char comm[KEYLOG_COMM_LEN];
};

/* Userspace-supplied OpenSSL/BoringSSL offset configuration (56 bytes) */
struct probe_config_t {
    __u32 target_pid;
    __u32 off_version;
    __u32 off_session;
    __u32 off_s3;
    __u32 off_s3_client_random;
    __u32 off_session_master_key;
    __u32 off_cipher_id;
    __u32 off_tls13_handshake_secret;
    __u32 off_session_cipher;
    __u32 off_session_cipher_id;
    __u32 off_tls13_client_app_secret;
    __u32 off_tls13_server_app_secret;
    __u32 off_tls13_exporter_secret;
    __u32 secret_len_hint;
};

struct secret_dedup_key_t {
    __u8 client_random[KEYLOG_RANDOM_LEN];
    __u8 label_tag;
    __u8 _pad[3];
};

/* Maps */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} keylog_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct probe_config_t);
} probe_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct secret_dedup_key_t);
    __type(value, __u8);
} seen_secrets SEC(".maps");

static __always_inline const struct probe_config_t *get_config(void) {
    __u32 key = 0;
    return (const struct probe_config_t *)bpf_map_lookup_elem(&probe_config, &key);
}

static __always_inline int is_all_zero_32(const __u8 *buf) {
    __u64 a = 0, b = 0, c = 0, d = 0;
    __builtin_memcpy(&a, buf + 0, 8);
    __builtin_memcpy(&b, buf + 8, 8);
    __builtin_memcpy(&c, buf + 16, 8);
    __builtin_memcpy(&d, buf + 24, 8);
    return (a | b | c | d) == 0;
}

static __always_inline void fill_header(struct keylog_event_t *evt, __u32 pid, __u8 stack_kind) {
    evt->pid = pid;
    evt->uid = (__u32)bpf_get_current_uid_gid();
    evt->stack_kind = stack_kind;
    evt->label_len = 0;
    evt->random_len = 0;
    evt->secret_len = 0;
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));
}

static __always_inline int read_client_random(
    const void *ssl_ptr,
    const struct probe_config_t *cfg,
    __u8 out_random[KEYLOG_RANDOM_LEN]
) {
    const void *s3_base = ssl_ptr;
    if (cfg->off_s3 != 0) {
        const void *s3_ptr = NULL;
        if (bpf_probe_read_user(&s3_ptr, sizeof(s3_ptr), (const __u8 *)ssl_ptr + cfg->off_s3) != 0) {
            return -1;
        }
        if (s3_ptr == NULL) {
            return -1;
        }
        s3_base = s3_ptr;
    }
    if (bpf_probe_read_user(out_random, KEYLOG_RANDOM_LEN, (const __u8 *)s3_base + cfg->off_s3_client_random) != 0) {
        return -1;
    }
    if (is_all_zero_32(out_random)) {
        return -1;
    }
    return 0;
}

static __always_inline int is_already_emitted(const __u8 client_random[KEYLOG_RANDOM_LEN], __u8 label_tag) {
    struct secret_dedup_key_t key = {0};
    __builtin_memcpy(key.client_random, client_random, KEYLOG_RANDOM_LEN);
    key.label_tag = label_tag;
    return bpf_map_lookup_elem(&seen_secrets, &key) != NULL;
}

static __always_inline void mark_emitted(const __u8 client_random[KEYLOG_RANDOM_LEN], __u8 label_tag) {
    struct secret_dedup_key_t key = {0};
    __builtin_memcpy(key.client_random, client_random, KEYLOG_RANDOM_LEN);
    key.label_tag = label_tag;
    __u8 marker = 1;
    bpf_map_update_elem(&seen_secrets, &key, &marker, BPF_ANY);
}

/*
 * Encodes well-known NSS labels via label_tag (label_len = 0, label[0] = label_tag)
 * so the compiled BPF object contains ZERO .rodata relocations.
 */
static __always_inline void emit_ssl_secret_tagged(
    __u32 pid,
    const __u8 client_random[KEYLOG_RANDOM_LEN],
    const void *secret_ptr,
    __u32 secret_len,
    __u8 label_tag
) {
    if (secret_len < 32 || secret_len > KEYLOG_SECRET_MAX) {
        return;
    }
    secret_len &= 0x7f;
    if (secret_len < 32 || secret_len > KEYLOG_SECRET_MAX) {
        return;
    }
    if (is_already_emitted(client_random, label_tag)) {
        return;
    }
    struct keylog_event_t *evt = bpf_ringbuf_reserve(&keylog_events, sizeof(*evt), 0);
    if (!evt) {
        return;
    }
    fill_header(evt, pid, STACK_OPENSSL);
    __builtin_memcpy(evt->client_random, client_random, KEYLOG_RANDOM_LEN);
    evt->random_len = KEYLOG_RANDOM_LEN;
    evt->label_len = 0;
    evt->label[0] = (char)label_tag;
    evt->label[1] = '\0';

    if (bpf_probe_read_user(evt->secret, secret_len, secret_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return;
    }
    if (is_all_zero_32(evt->secret)) {
        bpf_ringbuf_discard(evt, 0);
        return;
    }
    evt->secret_len = (__u8)secret_len;
    mark_emitted(client_random, label_tag);
    bpf_ringbuf_submit(evt, 0);
}

/*
 * 1. OpenSSL / BoringSSL ssl_log_secret(ssl, label, secret, secret_len)
 *    Preferred hook when symbol is available; captures every label directly.
 */
SEC("uprobe/ssl_log_secret")
int wirefin_ssl_log_secret(struct pt_regs *ctx) {
    const struct probe_config_t *cfg = get_config();
    if (!cfg) {
        return 0;
    }
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg->target_pid != 0 && cfg->target_pid != pid) {
        return 0;
    }

    const void *ssl_ptr = (const void *)PT_REGS_PARM1(ctx);
    const char *label_ptr = (const char *)PT_REGS_PARM2(ctx);
    const void *secret_ptr = (const void *)PT_REGS_PARM3(ctx);
    __u32 secret_len = (__u32)PT_REGS_PARM4(ctx);

    if (!ssl_ptr || !label_ptr || !secret_ptr) {
        return 0;
    }
    if (secret_len < 32 || secret_len > KEYLOG_SECRET_MAX) {
        return 0;
    }
    secret_len &= 0x7f;
    if (secret_len < 32 || secret_len > KEYLOG_SECRET_MAX) {
        return 0;
    }

    struct keylog_event_t *evt = bpf_ringbuf_reserve(&keylog_events, sizeof(*evt), 0);
    if (!evt) {
        return 0;
    }
    fill_header(evt, pid, STACK_OPENSSL);

    if (read_client_random(ssl_ptr, cfg, evt->client_random) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->random_len = KEYLOG_RANDOM_LEN;

    long nlabel = bpf_probe_read_user_str(evt->label, KEYLOG_LABEL_MAX, label_ptr);
    if (nlabel <= 1) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->label_len = (__u8)(nlabel - 1);

    if (bpf_probe_read_user(evt->secret, secret_len, secret_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    if (is_all_zero_32(evt->secret)) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->secret_len = (__u8)secret_len;
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

/*
 * 2. Fallback uprobe attached to SSL_do_handshake / SSL_write / SSL_write_ex /
 *    SSL_read / SSL_read_ex for stripped OpenSSL / BoringSSL builds without ssl_log_secret.
 */
SEC("uprobe/ssl_master_key")
int wirefin_ssl_master_key(struct pt_regs *ctx) {
    const struct probe_config_t *cfg = get_config();
    if (!cfg) {
        return 0;
    }
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg->target_pid != 0 && cfg->target_pid != pid) {
        return 0;
    }

    const void *ssl_ptr = (const void *)PT_REGS_PARM1(ctx);
    if (!ssl_ptr) {
        return 0;
    }

    __s32 tls_version = 0;
    if (bpf_probe_read_user(&tls_version, sizeof(tls_version), (const __u8 *)ssl_ptr + cfg->off_version) != 0) {
        return 0;
    }
    /* Ignore uninitialized or non-TLS SSL objects (TLS 1.0=0x0301 .. TLS 1.3=0x0304) */
    if (tls_version < 0x0301 || tls_version > 0x0304) {
        return 0;
    }

    __u8 client_random[KEYLOG_RANDOM_LEN] = {0};
    if (read_client_random(ssl_ptr, cfg, client_random) != 0) {
        return 0;
    }

    const void *session_ptr = NULL;
    if (cfg->off_session != 0) {
        bpf_probe_read_user(&session_ptr, sizeof(session_ptr), (const __u8 *)ssl_ptr + cfg->off_session);
    }

    /* TLS 1.0 / 1.1 / 1.2: 48-byte session->master_key */
    if (tls_version != 0x0304) {
        if (session_ptr != NULL && cfg->off_session_master_key != 0) {
            emit_ssl_secret_tagged(
                pid,
                client_random,
                (const __u8 *)session_ptr + cfg->off_session_master_key,
                48,
                1
            );
        }
        return 0;
    }

    /* TLS 1.3: resolve secret length from negotiated cipher suite (0x1302 SHA-384 = 48B, else 32B) */
    __u32 t13_len = 32;
    if (cfg->secret_len_hint == 48) {
        t13_len = 48;
    }
    if (session_ptr != NULL) {
        __u32 cipher_id = 0;
        const void *cipher_ptr = NULL;
        if (cfg->off_session_cipher != 0 &&
            bpf_probe_read_user(&cipher_ptr, sizeof(cipher_ptr), (const __u8 *)session_ptr + cfg->off_session_cipher) == 0 &&
            cipher_ptr != NULL && cfg->off_cipher_id != 0) {
            bpf_probe_read_user(&cipher_id, sizeof(cipher_id), (const __u8 *)cipher_ptr + cfg->off_cipher_id);
        }
        if (cipher_id == 0 && cfg->off_session_cipher_id != 0) {
            bpf_probe_read_user(&cipher_id, sizeof(cipher_id), (const __u8 *)session_ptr + cfg->off_session_cipher_id);
        }
        /* IANA TLS_AES_256_GCM_SHA384 = 0x1302 (OpenSSL stores 0x03001302) */
        if ((cipher_id & 0xffff) == 0x1302) {
            t13_len = 48;
        } else if ((cipher_id & 0xffff) == 0x1301 || (cipher_id & 0xffff) == 0x1303 || (cipher_id & 0xffff) == 0x00c6) {
            t13_len = 32;
        }
    }

    if (cfg->off_tls13_client_app_secret != 0) {
        emit_ssl_secret_tagged(pid, client_random, (const __u8 *)ssl_ptr + cfg->off_tls13_client_app_secret, t13_len, 4);
    }
    if (cfg->off_tls13_server_app_secret != 0) {
        emit_ssl_secret_tagged(pid, client_random, (const __u8 *)ssl_ptr + cfg->off_tls13_server_app_secret, t13_len, 5);
    }
    if (cfg->off_tls13_exporter_secret != 0) {
        emit_ssl_secret_tagged(pid, client_random, (const __u8 *)ssl_ptr + cfg->off_tls13_exporter_secret, t13_len, 6);
    }
    return 0;
}

/*
 * 3. Go 1.18+ crypto/tls.(*Config).writeKeyLog(label string, clientRandom, secret []byte) error
 *    Uses Go register ABI directly (zero struct offsets required).
 */
SEC("uprobe/go_tls_write_key_log")
int wirefin_go_tls_write_key_log(struct pt_regs *ctx) {
    const struct probe_config_t *cfg = get_config();
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg && cfg->target_pid != 0 && cfg->target_pid != pid) {
        return 0;
    }

    const void *label_ptr = (const void *)GO_REG_LABEL_PTR(ctx);
    __u64 label_len = (__u64)GO_REG_LABEL_LEN(ctx);
    const void *random_ptr = (const void *)GO_REG_RANDOM_PTR(ctx);
    __u64 random_len = (__u64)GO_REG_RANDOM_LEN(ctx);
    const void *secret_ptr = (const void *)GO_REG_SECRET_PTR(ctx);
    __u64 secret_len = (__u64)GO_REG_SECRET_LEN(ctx);

    if (!label_ptr || !random_ptr || !secret_ptr) {
        return 0;
    }
    if (label_len == 0 || label_len >= KEYLOG_LABEL_MAX) {
        return 0;
    }
    if (random_len != KEYLOG_RANDOM_LEN) {
        return 0;
    }
    if (secret_len < 32 || secret_len > KEYLOG_SECRET_MAX) {
        return 0;
    }

    __u32 bounded_label = (__u32)label_len & 0x3f;
    if (bounded_label == 0 || bounded_label >= KEYLOG_LABEL_MAX) {
        return 0;
    }
    __u32 bounded_secret = (__u32)secret_len & 0x7f;
    if (bounded_secret < 32 || bounded_secret > KEYLOG_SECRET_MAX) {
        return 0;
    }

    struct keylog_event_t *evt = bpf_ringbuf_reserve(&keylog_events, sizeof(*evt), 0);
    if (!evt) {
        return 0;
    }
    fill_header(evt, pid, STACK_GO_TLS);

    if (bpf_probe_read_user(evt->label, bounded_label, label_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->label[bounded_label] = '\0';
    evt->label_len = (__u8)bounded_label;

    if (bpf_probe_read_user(evt->client_random, KEYLOG_RANDOM_LEN, random_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->random_len = KEYLOG_RANDOM_LEN;

    if (bpf_probe_read_user(evt->secret, bounded_secret, secret_ptr) != 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    if (is_all_zero_32(evt->secret)) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }
    evt->secret_len = (__u8)bounded_secret;
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
