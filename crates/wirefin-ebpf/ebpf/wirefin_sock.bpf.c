// SPDX-License-Identifier: Apache-2.0
// Wirefin Linux eBPF kprobe program for routine socket/process/cgroup context collection.
// Completely independent from TLS key extraction (wirefin_tls.bpf.c): zero SSL/TLS hooks.
//
// Builds two complementary objects from one source:
// 1. Modern enhanced tier (Linux >= 5.8, RingBuf + cgroup_id, CO-RE/BTF-ready):
//      clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c wirefin_sock.bpf.c -o wirefin_sock.bpf.o
// 2. Universal legacy tier (Linux >= 4.14, PerfEventArray + bpf_probe_read, zero BTF required):
//      clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -DWIREFIN_BPF_LEGACY -c wirefin_sock.bpf.c -o wirefin_sock_legacy.bpf.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

#ifndef NULL
#define NULL ((void *)0)
#endif

/* BPF map types */
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27

/* BPF flags */
#define BPF_ANY 0
#define BPF_F_CURRENT_CPU 0xffffffffULL

/* Address families & IP protocols */
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

/* Throttle window: skip re-emitting the same (sk_ptr, pid_tgid) within 5 seconds. */
#define SOCK_THROTTLE_NS 5000000000ULL

/* Fixed ABI sizes (must match crates/wirefin-ebpf/src/sock_ctx.rs) */
#define SOCK_CTX_COMM_LEN 16

/* Minimal BTF-style map definition helper */
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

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
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#define PT_REGS_PARM1(x) ((x)->regs[0])
#else
#error "Unsupported target architecture: define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif

/* BPF helper declarations */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;

#ifdef WIREFIN_BPF_LEGACY
/* Universal Linux >= 4.14 helpers (no BTF, no RingBuf, no cgroup_id required). */
static long (*bpf_probe_read)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)4;
static long (*bpf_perf_event_output)(void *ctx, void *map, __u64 flags, void *data, __u64 size) = (void *)25;
#define WIREFIN_PROBE_READ(dst, sz, ptr) bpf_probe_read((dst), (sz), (ptr))
#else
/* Modern Linux >= 5.8 enhanced helpers (RingBuf + cgroup_id, CO-RE/BTF-ready). */
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
#define WIREFIN_PROBE_READ(dst, sz, ptr) bpf_probe_read_kernel((dst), (sz), (ptr))
#endif

/* Socket/process context event (72 bytes, 8-byte aligned). */
struct sock_ctx_event_t {
    __u32 pid;
    __u32 tid;
    __u64 cgroup_id;
    __u8 proto;
    __u8 family;
    __u16 local_port;
    __u16 remote_port;
    __u16 reserved;
    __u8 local_ip[16];
    __u8 remote_ip[16];
    char comm[SOCK_CTX_COMM_LEN];
};

struct sock_throttle_key_t {
    __u64 sk_ptr;
    __u64 pid_tgid;
};

/* Maps */
#ifdef WIREFIN_BPF_LEGACY
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, 4);
    __uint(value_size, 4);
} sock_events SEC(".maps");
#else
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} sock_events SEC(".maps");
#endif

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct sock_throttle_key_t);
    __type(value, __u64);
} sock_throttle SEC(".maps");

static __always_inline int emit_sock_ctx(struct pt_regs *ctx, const void *sk, __u8 proto) {
    if (!sk) {
        return 0;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 now_ns = bpf_ktime_get_ns();

    struct sock_throttle_key_t tkey = {
        .sk_ptr = (__u64)sk,
        .pid_tgid = pid_tgid,
    };
    __u64 *last_ns = bpf_map_lookup_elem(&sock_throttle, &tkey);
    if (last_ns && (now_ns - *last_ns) < SOCK_THROTTLE_NS) {
        return 0;
    }

    /* Read first 18 bytes of struct sock_common (ABI-stable across Linux 3.x–6.x):
     *   0..4:  skc_daddr (be32)
     *   4..8:  skc_rcv_saddr (be32)
     *   12..14: skc_dport (be16)
     *   14..16: skc_num (host u16)
     *   16..18: skc_family (host u16)
     */
    __u8 hdr[18] = {0};
    if (WIREFIN_PROBE_READ(hdr, sizeof(hdr), sk) != 0) {
        return 0;
    }

    __u16 skc_dport_be = 0;
    __u16 skc_num = 0;
    __u16 skc_family = 0;
    __builtin_memcpy(&skc_dport_be, hdr + 12, sizeof(skc_dport_be));
    __builtin_memcpy(&skc_num, hdr + 14, sizeof(skc_num));
    __builtin_memcpy(&skc_family, hdr + 16, sizeof(skc_family));

    __u16 remote_port = ((skc_dport_be & 0x00ff) << 8) | ((skc_dport_be & 0xff00) >> 8);
    __u16 local_port = skc_num;
    if (local_port == 0 || remote_port == 0) {
        return 0;
    }

    __u8 out_family = 0;
    __u8 local_ip[16] = {0};
    __u8 remote_ip[16] = {0};

    if (skc_family == AF_INET) {
        out_family = 4;
        __builtin_memcpy(remote_ip, hdr + 0, 4);
        __builtin_memcpy(local_ip, hdr + 4, 4);
    } else if (skc_family == AF_INET6) {
        out_family = 6;
        /* struct sock_common (64-bit Linux 4.x–6.x): skc_v6_daddr @56, skc_v6_rcv_saddr @72 */
        if (WIREFIN_PROBE_READ(remote_ip, 16, (const __u8 *)sk + 56) != 0) {
            return 0;
        }
        if (WIREFIN_PROBE_READ(local_ip, 16, (const __u8 *)sk + 72) != 0) {
            return 0;
        }
    } else {
        return 0;
    }

#ifdef WIREFIN_BPF_LEGACY
    struct sock_ctx_event_t evt;
    __builtin_memset(&evt, 0, sizeof(evt));
    evt.pid = (__u32)(pid_tgid >> 32);
    evt.tid = (__u32)pid_tgid;
    evt.cgroup_id = 0;
    evt.proto = proto;
    evt.family = out_family;
    evt.local_port = local_port;
    evt.remote_port = remote_port;
    evt.reserved = 0;
    __builtin_memcpy(evt.local_ip, local_ip, 16);
    __builtin_memcpy(evt.remote_ip, remote_ip, 16);
    bpf_get_current_comm(evt.comm, sizeof(evt.comm));

    bpf_map_update_elem(&sock_throttle, &tkey, &now_ns, BPF_ANY);
    bpf_perf_event_output(ctx, &sock_events, BPF_F_CURRENT_CPU, &evt, sizeof(evt));
#else
    (void)ctx;
    struct sock_ctx_event_t *evt = bpf_ringbuf_reserve(&sock_events, sizeof(*evt), 0);
    if (!evt) {
        return 0;
    }

    evt->pid = (__u32)(pid_tgid >> 32);
    evt->tid = (__u32)pid_tgid;
    evt->cgroup_id = bpf_get_current_cgroup_id();
    evt->proto = proto;
    evt->family = out_family;
    evt->local_port = local_port;
    evt->remote_port = remote_port;
    evt->reserved = 0;
    __builtin_memcpy(evt->local_ip, local_ip, 16);
    __builtin_memcpy(evt->remote_ip, remote_ip, 16);
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));

    bpf_map_update_elem(&sock_throttle, &tkey, &now_ns, BPF_ANY);
    bpf_ringbuf_submit(evt, 0);
#endif
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int wirefin_kprobe_tcp_sendmsg(struct pt_regs *ctx) {
    const void *sk = (const void *)PT_REGS_PARM1(ctx);
    return emit_sock_ctx(ctx, sk, IPPROTO_TCP);
}

SEC("kprobe/tcp_cleanup_rbuf")
int wirefin_kprobe_tcp_cleanup_rbuf(struct pt_regs *ctx) {
    const void *sk = (const void *)PT_REGS_PARM1(ctx);
    return emit_sock_ctx(ctx, sk, IPPROTO_TCP);
}

SEC("kprobe/udp_sendmsg")
int wirefin_kprobe_udp_sendmsg(struct pt_regs *ctx) {
    const void *sk = (const void *)PT_REGS_PARM1(ctx);
    return emit_sock_ctx(ctx, sk, IPPROTO_UDP);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
