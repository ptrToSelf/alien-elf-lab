#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/*
 * Dedicated page-isolated branch gates in an orphan aligned section (.gate_page)
 * so mprotect(RX -> RW -> RX) never removes PROT_EXEC from main() or restore_gates().
 *
 * Demonstrates BOTH equal-length x86-64 opcode slice families:
 *   1. Short rel8 (2 B):  0xEB <rel8> (jmp)      <-> 0x74 <rel8> (je)
 *   2. Near  rel32 (6 B): 0x90 0xE9 <rel32> (nop; jmp) <-> 0x0F 0x84 <rel32> (je)
 */
__attribute__((section(".gate_page"), aligned(4096), noinline, used))
int gate_short_rel8(void) {
    int status;
    __asm__ volatile (
        "movl $1, %%eax\n\t"
        "testl %%eax, %%eax\n\t"          /* Guarantees ZF == 0 */
        ".globl gate_short_site\n\t"
        "gate_short_site:\n\t"
        ".byte 0xeb, (.Lshort_ok - gate_short_site - 2)\n\t"
        "movl $1, %0\n\t"
        "jmp .Lshort_done\n\t"
        ".Lshort_ok:\n\t"
        "movl $0, %0\n\t"
        ".Lshort_done:\n\t"
        : "=a"(status)
        :
        : "cc"
    );
    return status;
}

__attribute__((section(".gate_page"), noinline, used))
int gate_near_rel32(void) {
    int status;
    __asm__ volatile (
        "movl $1, %%eax\n\t"
        "testl %%eax, %%eax\n\t"          /* Guarantees ZF == 0 */
        ".globl gate_near_site\n\t"
        "gate_near_site:\n\t"
        ".byte 0x90, 0xe9\n\t"            /* 6-byte nop; jmp rel32 */
        ".long (.Lnear_ok - gate_near_site - 6)\n\t"
        "movl $1, %0\n\t"
        "jmp .Lnear_done\n\t"
        ".Lnear_ok:\n\t"
        "movl $0, %0\n\t"
        ".Lnear_done:\n\t"
        : "=a"(status)
        :
        : "cc"
    );
    return status;
}

#ifdef ENABLE_RUNTIME_SLICER
extern uint8_t gate_short_site[];
extern uint8_t gate_near_site[];

/*
 * Restores both static decoy je opcodes back to equal-length jmp encodings
 * using byte deltas (0x74 ^ 0x9F = 0xEB; {0x0F, 0x84} ^ {0x9F, 0x6D} = {0x90, 0xE9})
 * under strict page-isolated W^X mprotect(RX -> RW -> RX).
 */
__attribute__((noinline))
static int restore_gates(void) {
    long page_sz_l = sysconf(_SC_PAGESIZE);
    if (page_sz_l <= 0) return -1;
    uintptr_t page_sz = (uintptr_t)page_sz_l;

    volatile uint8_t *s_ptr = (volatile uint8_t *)gate_short_site;
    volatile uint8_t *n_ptr = (volatile uint8_t *)gate_near_site;
    uintptr_t gate_page  = ((uintptr_t)gate_short_site) & ~(page_sz - 1u);
    uintptr_t near_page  = ((uintptr_t)gate_near_site) & ~(page_sz - 1u);
    uintptr_t self_page  = ((uintptr_t)&restore_gates) & ~(page_sz - 1u);
    uintptr_t patch_page = ((uintptr_t)&&wx_site) & ~(page_sz - 1u);

    if (gate_page != near_page || gate_page == self_page || gate_page == patch_page) {
        return -1;
    }
    if (s_ptr[0] != 0x74u || n_ptr[0] != 0x0Fu || n_ptr[1] != 0x84u) {
        return -1;
    }

wx_site:
    if (mprotect((void *)gate_page, (size_t)page_sz, PROT_READ | PROT_WRITE) != 0) {
        return -1;
    }
    s_ptr[0] = (uint8_t)(s_ptr[0] ^ 0x9Fu); /* 0x74 (je rel8)  -> 0xEB (jmp rel8) */
    n_ptr[0] = (uint8_t)(n_ptr[0] ^ 0x9Fu); /* 0x0F            -> 0x90 (nop)      */
    n_ptr[1] = (uint8_t)(n_ptr[1] ^ 0x6Du); /* 0x84 (je rel32) -> 0xE9 (jmp rel32)*/
    if (mprotect((void *)gate_page, (size_t)page_sz, PROT_READ | PROT_EXEC) != 0) {
        return -1;
    }
    return 0;
}
#endif

int main(int argc, char **argv) {
#ifdef ENABLE_RUNTIME_SLICER
    int skip = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-slice") == 0) skip = 1;
    }
    if (!skip) {
        (void)restore_gates();
    }
#else
    (void)argc;
    (void)argv;
#endif

    if (gate_short_rel8() != 0 || gate_near_rel32() != 0) {
        return 1;
    }
    puts("Hello, world!");
    return 0;
}
