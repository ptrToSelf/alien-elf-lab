#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef LAVA_PROTECT
#include "crypto_min.h"

#define LAVA_META_MAGIC     0x4C415641454C4631ULL /* "LAVAELF1" LE */ 
/* OMG STATIC MAGIC */
#define LAVA_META_VERSION   1u
#define LAVA_MODE_NAIVE     1u
#define LAVA_MODE_SPARSE64  2u
#define LAVA_MODE_CACHE     3u
#define LAVA_FRAME_SIZE     (8u * 1024u * 1024u)
#define LAVA_SPARSE_CHUNKS  64u
#define LAVA_CHUNK_SIZE     64u
#define LAVA_MSG_MAX        32u
#define LAVA_DIGEST_REC_SZ  56u

typedef struct __attribute__((packed)) {
    uint64_t magic;
    uint32_t version;
    uint32_t mode;
    uint64_t epoch_id;
    uint32_t code_len;
    uint32_t msg_len;
    uint8_t  salt[32];
    uint8_t  nonce[12];
    uint8_t  auth_tag[32];
} lava_meta_t;

/* Public epoch metadata patched offline by lava_build.py; contains zero key material. */
__attribute__((section(".rodata.lava_meta"), aligned(8), used))
const lava_meta_t g_lava_meta = {
    .magic    = LAVA_META_MAGIC,
    .version  = LAVA_META_VERSION,
    .mode     = 0u,
    .epoch_id = 0u,
    .code_len = 0u,
    .msg_len  = 0u,
    .salt     = {0},
    .nonce    = {0},
    .auth_tag = {0},
};

/* ChaCha20 ciphertext of the puts() message; zero plaintext string exists on disk. */
__attribute__((section(".rodata.lava_msg"), aligned(8), used))
const uint8_t g_lava_msg_ct[LAVA_MSG_MAX] = {0};

/*
 * Page-isolated executable slice encrypted in place on disk by lava_build.py.
 * Uses only register arguments (no RIP-relative literals) and lives in its own
 * 4 KiB section so mprotect(RX -> RW -> RX) never faults the decryptor.
 */
__attribute__((section(".lava_page"), aligned(4096), noinline, used))
int lava_exec_puts(int (*puts_fn)(const char *), const char *msg) {
    return puts_fn(msg) >= 0 ? 0 : 1;
}

static inline void put_le64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(v >> (i * 8));
}

static inline void put_le32(uint8_t out[4], uint32_t v) {
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)(v >> (i * 8));
}

static inline uint32_t get_le32(const uint8_t p[4]) {
    return ((uint32_t)p[0])       | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t get_le64(const uint8_t p[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i] << (i * 8));
    return v;
}

static int pread_full(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, off + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int open_verified_file(const char *path, off_t expected_size) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != expected_size) {
        close(fd);
        return -1;
    }
    return fd;
}

static int fetch_naive_full(const char *dir, uint64_t epoch_id, uint8_t out[32]) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/epoch_%llu.frame",
                     dir, (unsigned long long)epoch_id);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;

    int fd = open_verified_file(path, (off_t)LAVA_FRAME_SIZE);
    if (fd < 0) return -1;

    uint8_t buf[65536];
    sha256_ctx_t ctx;
    sha256_init(&ctx);

    off_t off = 0;
    while (off < (off_t)LAVA_FRAME_SIZE) {
        size_t want = sizeof(buf);
        if ((off_t)want > (off_t)LAVA_FRAME_SIZE - off) {
            want = (size_t)((off_t)LAVA_FRAME_SIZE - off);
        }
        if (pread_full(fd, buf, want, off) != 0) {
            explicit_bzero(buf, sizeof(buf));
            explicit_bzero(&ctx, sizeof(ctx));
            close(fd);
            return -1;
        }
        sha256_update(&ctx, buf, want);
        off += (off_t)want;
    }
    close(fd);
    sha256_final(&ctx, out);
    explicit_bzero(buf, sizeof(buf));
    return 0;
}

static int fetch_sparse64(const char *dir, uint64_t epoch_id,
                          const uint8_t salt[32], uint8_t out[32]) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/epoch_%llu.frame",
                     dir, (unsigned long long)epoch_id);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;

    int fd = open_verified_file(path, (off_t)LAVA_FRAME_SIZE);
    if (fd < 0) return -1;

    const uint32_t mask = (LAVA_FRAME_SIZE / LAVA_CHUNK_SIZE) - 1u;
    uint8_t idx_nonce[12] = {0};
    put_le64(idx_nonce, epoch_id);
    idx_nonce[8] = 'L'; idx_nonce[9] = 'V'; idx_nonce[10] = '6'; idx_nonce[11] = '4';

    uint8_t idx_bytes[LAVA_SPARSE_CHUNKS * 4u];
    for (uint32_t blk = 0; blk < 4u; blk++) {
        chacha20_block(salt, blk, idx_nonce, idx_bytes + blk * 64u);
    }

    sha256_ctx_t ctx;
    static const uint8_t dom[] = "LAVA-SPARSE-V1";
    uint8_t ep_le[8];
    put_le64(ep_le, epoch_id);
    sha256_init(&ctx);
    sha256_update(&ctx, dom, sizeof(dom) - 1);
    sha256_update(&ctx, ep_le, sizeof(ep_le));
    sha256_update(&ctx, salt, 32u);

    uint8_t chunk[LAVA_CHUNK_SIZE];
    for (uint32_t i = 0; i < LAVA_SPARSE_CHUNKS; i++) {
        uint32_t idx = get_le32(idx_bytes + i * 4u) & mask;
        if (pread_full(fd, chunk, sizeof(chunk), (off_t)idx * LAVA_CHUNK_SIZE) != 0) {
            explicit_bzero(chunk, sizeof(chunk));
            explicit_bzero(idx_bytes, sizeof(idx_bytes));
            explicit_bzero(&ctx, sizeof(ctx));
            close(fd);
            return -1;
        }
        uint8_t idx_le[4];
        put_le32(idx_le, idx);
        sha256_update(&ctx, idx_le, sizeof(idx_le));
        sha256_update(&ctx, chunk, sizeof(chunk));
    }

    close(fd);
    sha256_final(&ctx, out);
    explicit_bzero(chunk, sizeof(chunk));
    explicit_bzero(idx_bytes, sizeof(idx_bytes));
    return 0;
}

static int fetch_epoch_cache(const char *dir, uint64_t epoch_id, uint8_t out[32]) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/epoch_%llu.digest",
                     dir, (unsigned long long)epoch_id);
    if (n <= 0 || (size_t)n >= sizeof(path)) return -1;

    int fd = open_verified_file(path, (off_t)LAVA_DIGEST_REC_SZ);
    if (fd < 0) return -1;

    uint8_t rec[LAVA_DIGEST_REC_SZ];
    if (pread_full(fd, rec, sizeof(rec), 0) != 0) {
        explicit_bzero(rec, sizeof(rec));
        close(fd);
        return -1;
    }
    close(fd);

    if (memcmp(rec, "LAVACCH1", 8) != 0 || get_le64(rec + 8) != epoch_id) {
        explicit_bzero(rec, sizeof(rec));
        return -1;
    }
    memcpy(out, rec + 24, 32u);
    explicit_bzero(rec, sizeof(rec));
    return 0;
}

static void chacha20_xor_buf(const uint8_t key[32], uint32_t counter,
                             const uint8_t nonce[12], uint8_t *buf, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, ks);
        size_t n = (len - off < 64u) ? (len - off) : 64u;
        for (size_t i = 0; i < n; i++) {
            buf[off + i] ^= ks[i];
        }
        off += n;
    }
    explicit_bzero(ks, sizeof(ks));
}

static int unlock_and_run(const char *oracle_dir) {
    /* Volatile copy prevents gcc -O2 from constant-folding offline-patched .rodata fields. */
    lava_meta_t meta;
    const volatile uint8_t *msrc = (const volatile uint8_t *)&g_lava_meta;
    uint8_t *mdst = (uint8_t *)&meta;
    for (size_t i = 0; i < sizeof(meta); i++) mdst[i] = msrc[i];

    if (meta.magic != LAVA_META_MAGIC || meta.version != LAVA_META_VERSION ||
        meta.code_len == 0 || meta.code_len > 4096 ||
        meta.msg_len == 0 || meta.msg_len >= LAVA_MSG_MAX) {
        explicit_bzero(&meta, sizeof(meta));
        return 1;
    }

    uint8_t msg_buf[LAVA_MSG_MAX];
    const volatile uint8_t *csrc = (const volatile uint8_t *)g_lava_msg_ct;
    for (size_t i = 0; i < LAVA_MSG_MAX; i++) msg_buf[i] = csrc[i];

    long page_sz_l = sysconf(_SC_PAGESIZE);
    if (page_sz_l <= 0) {
        explicit_bzero(&meta, sizeof(meta));
        explicit_bzero(msg_buf, sizeof(msg_buf));
        return 1;
    }
    uintptr_t page_sz = (uintptr_t)page_sz_l;
    uintptr_t code_va = (uintptr_t)&lava_exec_puts;
    uintptr_t code_page = code_va & ~(page_sz - 1u);
    uintptr_t self_page = ((uintptr_t)&unlock_and_run) & ~(page_sz - 1u);
    uintptr_t patch_pc_page = ((uintptr_t)&&wx_decrypt_site) & ~(page_sz - 1u);
    if (code_page == self_page || code_page == patch_pc_page) {
        explicit_bzero(&meta, sizeof(meta));
        explicit_bzero(msg_buf, sizeof(msg_buf));
        return 1;
    }

    uint8_t frame_entropy[32];
    uint8_t kdf_key[32];
    uint8_t expected_tag[32];
    int rc = 1;

    switch (meta.mode) {
    case LAVA_MODE_NAIVE:
        if (fetch_naive_full(oracle_dir, meta.epoch_id, frame_entropy) != 0) goto cleanup;
        break;
    case LAVA_MODE_SPARSE64:
        if (fetch_sparse64(oracle_dir, meta.epoch_id, meta.salt, frame_entropy) != 0) goto cleanup;
        break;
    case LAVA_MODE_CACHE:
        if (fetch_epoch_cache(oracle_dir, meta.epoch_id, frame_entropy) != 0) goto cleanup;
        break;
    default:
        goto cleanup;
    }

    {
        sha256_ctx_t kctx;
        static const uint8_t dom[] = "LAVA-KDF-V1";
        uint8_t ep_le[8];
        put_le64(ep_le, meta.epoch_id);
        sha256_init(&kctx);
        sha256_update(&kctx, dom, sizeof(dom) - 1);
        sha256_update(&kctx, ep_le, sizeof(ep_le));
        sha256_update(&kctx, meta.salt, 32u);
        sha256_update(&kctx, frame_entropy, 32u);
        sha256_final(&kctx, kdf_key);
    }

    /* Authenticate encrypted code + encrypted message before touching executable memory. */
    {
        sha256_ctx_t tctx;
        static const uint8_t dom[] = "LAVA-TAG-V1";
        uint8_t ep_le[8];
        put_le64(ep_le, meta.epoch_id);
        sha256_init(&tctx);
        sha256_update(&tctx, dom, sizeof(dom) - 1);
        sha256_update(&tctx, kdf_key, 32u);
        sha256_update(&tctx, ep_le, sizeof(ep_le));
        sha256_update(&tctx, meta.salt, 32u);
        sha256_update(&tctx, (const uint8_t *)code_va, meta.code_len);
        sha256_update(&tctx, msg_buf, meta.msg_len);
        sha256_final(&tctx, expected_tag);
    }

    if (ct_memcmp(expected_tag, meta.auth_tag, 32u) != 0) {
        goto cleanup;
    }

    /* Decrypt message on stack (counter = 100) and code slice in place (counter = 1). */
    chacha20_xor_buf(kdf_key, 100u, meta.nonce, msg_buf, meta.msg_len);
    msg_buf[meta.msg_len] = '\0';

wx_decrypt_site:
    if (mprotect((void *)code_page, (size_t)page_sz, PROT_READ | PROT_WRITE) != 0) {
        goto cleanup;
    }
    chacha20_xor_buf(kdf_key, 1u, meta.nonce, (uint8_t *)code_va, meta.code_len);
    explicit_bzero(frame_entropy, sizeof(frame_entropy));
    explicit_bzero(kdf_key, sizeof(kdf_key));
    explicit_bzero(expected_tag, sizeof(expected_tag));
    explicit_bzero(&meta, sizeof(meta));

    if (mprotect((void *)code_page, (size_t)page_sz, PROT_READ | PROT_EXEC) != 0) {
        explicit_bzero(msg_buf, sizeof(msg_buf));
        return 1;
    }

    rc = lava_exec_puts(puts, (const char *)msg_buf);

cleanup:
    explicit_bzero(&meta, sizeof(meta));
    explicit_bzero(msg_buf, sizeof(msg_buf));
    explicit_bzero(frame_entropy, sizeof(frame_entropy));
    explicit_bzero(kdf_key, sizeof(kdf_key));
    explicit_bzero(expected_tag, sizeof(expected_tag));
    return rc;
}
#endif

int main(int argc, char **argv) {
#ifdef LAVA_PROTECT
    const char *oracle_dir = "frames";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-decrypt") == 0) {
            return 1;
        }
        if (strcmp(argv[i], "--oracle-dir") == 0 && i + 1 < argc) {
            oracle_dir = argv[++i];
        }
    }
    return unlock_and_run(oracle_dir);
#else
    (void)argc;
    (void)argv;
    puts("Hello, world!");
    return 0;
#endif
}
