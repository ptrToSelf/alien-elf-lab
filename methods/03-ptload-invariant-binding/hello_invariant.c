#define _GNU_SOURCE
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#ifdef INVARIANT_BIND
#include "crypto_min.h"

#define INV_META_MAGIC   0x494E5642494E4431ULL /* "INVBIND1" LE */
#define INV_META_VERSION 1u
#define INV_MSG_MAX      32u

typedef struct __attribute__((packed)) {
    uint64_t magic;
    uint32_t version;
    uint32_t msg_len;
    uint8_t  salt[32];
    uint8_t  nonce[12];
    uint8_t  auth_tag[32];
} inv_meta_t;

__attribute__((section(".rodata.inv_meta"), aligned(8), used))
const inv_meta_t g_inv_meta = {
    .magic    = INV_META_MAGIC,
    .version  = INV_META_VERSION,
    .msg_len  = 0u,
    .salt     = {0},
    .nonce    = {0},
    .auth_tag = {0},
};

__attribute__((section(".rodata.inv_msg"), aligned(8), used))
const uint8_t g_inv_msg_ct[INV_MSG_MAX] = {0};

/* Anchor string in immutable .rodata used by verify.py for 1-bit tamper tests. */
__attribute__((used))
const char g_inv_rodata_anchor[] = "METHODS-IMMUTABLE-RODATA-ANCHOR";

static inline void put_le64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (i * 8));
}

typedef struct {
    sha256_ctx_t ctx;
    int          found_main;
} inv_hash_state_t;

static void hash_segment_with_zeros(sha256_ctx_t *ctx, const uint8_t *seg_ptr,
                                    uintptr_t seg_start, size_t seg_len,
                                    uintptr_t z1_va, size_t z1_len,
                                    uintptr_t z2_va, size_t z2_len) {
    static const uint8_t zero_blk[64] = {0};
    uintptr_t cur = seg_start;
    uintptr_t end = seg_start + seg_len;

    while (cur < end) {
        int in_z1 = (cur >= z1_va && cur < z1_va + z1_len);
        int in_z2 = (cur >= z2_va && cur < z2_va + z2_len);
        if (in_z1 || in_z2) {
            uintptr_t zend = in_z1 ? (z1_va + z1_len) : (z2_va + z2_len);
            if (zend > end) zend = end;
            size_t rem = (size_t)(zend - cur);
            while (rem > 0) {
                size_t step = rem < sizeof(zero_blk) ? rem : sizeof(zero_blk);
                sha256_update(ctx, zero_blk, step);
                rem -= step;
            }
            cur = zend;
            continue;
        }
        uintptr_t next = end;
        if (z1_va > cur && z1_va < next) next = z1_va;
        if (z2_va > cur && z2_va < next) next = z2_va;
        sha256_update(ctx, seg_ptr + (cur - seg_start), (size_t)(next - cur));
        cur = next;
    }
}

/*
 * Hashes strictly immutable (PF_W == 0) PT_LOAD segments of the main PIE binary
 * for exact p_filesz bytes. Excludes PF_W segments (mutated by ld.so under ASLR)
 * and substitutes zeros for g_inv_meta / g_inv_msg_ct so offline and runtime
 * hashes match bit-for-bit across ASLR runs.
 */
static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    inv_hash_state_t *st = (inv_hash_state_t *)data;
    if (info->dlpi_name == NULL || info->dlpi_name[0] != '\0') return 0;
    st->found_main = 1;

    uintptr_t base    = (uintptr_t)info->dlpi_addr;
    uintptr_t meta_va = (uintptr_t)&g_inv_meta - base;
    uintptr_t msg_va  = (uintptr_t)g_inv_msg_ct - base;

    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || (ph->p_flags & PF_W) != 0) continue;

        uint8_t hdr[16];
        put_le64(hdr + 0, (uint64_t)ph->p_vaddr);
        put_le64(hdr + 8, (uint64_t)ph->p_filesz);
        sha256_update(&st->ctx, hdr, sizeof(hdr));

        hash_segment_with_zeros(
            &st->ctx,
            (const uint8_t *)(base + ph->p_vaddr),
            (uintptr_t)ph->p_vaddr,
            (size_t)ph->p_filesz,
            meta_va, sizeof(inv_meta_t),
            msg_va, sizeof(g_inv_msg_ct)
        );
    }
    return 1;
}

static int run_bound(void) {
    inv_meta_t meta;
    const volatile uint8_t *msrc = (const volatile uint8_t *)&g_inv_meta;
    uint8_t *mdst = (uint8_t *)&meta;
    for (size_t i = 0; i < sizeof(meta); i++) mdst[i] = msrc[i];

    if (meta.magic != INV_META_MAGIC || meta.version != INV_META_VERSION ||
        meta.msg_len == 0 || meta.msg_len >= INV_MSG_MAX) {
        explicit_bzero(&meta, sizeof(meta));
        return 1;
    }

    uint8_t msg_buf[INV_MSG_MAX];
    const volatile uint8_t *csrc = (const volatile uint8_t *)g_inv_msg_ct;
    for (size_t i = 0; i < INV_MSG_MAX; i++) msg_buf[i] = csrc[i];

    inv_hash_state_t hst;
    static const uint8_t inv_dom[] = "INV-PTLOAD-V1";
    sha256_init(&hst.ctx);
    sha256_update(&hst.ctx, inv_dom, sizeof(inv_dom) - 1);
    hst.found_main = 0;
    dl_iterate_phdr(phdr_cb, &hst);

    uint8_t elf_hash[32];
    uint8_t kdf_key[32];
    uint8_t expected_tag[32];
    uint8_t ks[64];
    int rc = 1;

    if (!hst.found_main) goto cleanup;
    sha256_final(&hst.ctx, elf_hash);

    {
        sha256_ctx_t kctx;
        static const uint8_t dom[] = "INV-KDF-V1";
        sha256_init(&kctx);
        sha256_update(&kctx, dom, sizeof(dom) - 1);
        sha256_update(&kctx, meta.salt, 32u);
        sha256_update(&kctx, elf_hash, 32u);
        sha256_final(&kctx, kdf_key);
    }

    {
        sha256_ctx_t tctx;
        static const uint8_t dom[] = "INV-TAG-V1";
        sha256_init(&tctx);
        sha256_update(&tctx, dom, sizeof(dom) - 1);
        sha256_update(&tctx, kdf_key, 32u);
        sha256_update(&tctx, meta.salt, 32u);
        sha256_update(&tctx, msg_buf, meta.msg_len);
        sha256_final(&tctx, expected_tag);
    }

    if (ct_memcmp(expected_tag, meta.auth_tag, 32u) != 0) {
        goto cleanup;
    }

    chacha20_block(kdf_key, 1u, meta.nonce, ks);
    for (uint32_t i = 0; i < meta.msg_len; i++) msg_buf[i] ^= ks[i];
    msg_buf[meta.msg_len] = '\0';

    explicit_bzero(elf_hash, sizeof(elf_hash));
    explicit_bzero(kdf_key, sizeof(kdf_key));
    explicit_bzero(expected_tag, sizeof(expected_tag));
    explicit_bzero(ks, sizeof(ks));

    puts((const char *)msg_buf);
    rc = 0;

cleanup:
    explicit_bzero(&hst, sizeof(hst));
    explicit_bzero(&meta, sizeof(meta));
    explicit_bzero(msg_buf, sizeof(msg_buf));
    explicit_bzero(elf_hash, sizeof(elf_hash));
    explicit_bzero(kdf_key, sizeof(kdf_key));
    explicit_bzero(expected_tag, sizeof(expected_tag));
    explicit_bzero(ks, sizeof(ks));
    return rc;
}
#endif

int main(void) {
#ifdef INVARIANT_BIND
    return run_bound();
#else
    puts("Hello, world!");
    return 0;
#endif
}
