#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef ENABLE_COMPOSED
#include "slicer_runtime.h"
#endif

__attribute__((section(".gate_page"), aligned(4096), noinline, used))
int protected_gate(void) {
    int status;
    __asm__ volatile (
        "movl $1, %%eax\n\t"
        "testl %%eax, %%eax\n\t"
        ".globl gate_branch_site\n\t"
        "gate_branch_site:\n\t"
        ".byte 0xeb, (.Lgate_ok - gate_branch_site - 2)\n\t"
        "movl $1, %0\n\t"
        "jmp .Lgate_done\n\t"
        ".Lgate_ok:\n\t"
        "movl $0, %0\n\t"
        ".Lgate_done:\n\t"
        : "=a"(status)
        :
        : "cc"
    );
    return status;
}

int main(int argc, char **argv) {
#ifdef ENABLE_COMPOSED
    int skip_slice = 0;
    const char *oracle_dir = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-slice") == 0) {
            skip_slice = 1;
        } else if (strcmp(argv[i], "--oracle-dir") == 0 && i + 1 < argc) {
            oracle_dir = argv[++i];
        }
    }
    if (!skip_slice) {
        (void)slicer_unlock_gate(oracle_dir);
    }
#else
    (void)argc;
    (void)argv;
#endif

    if (protected_gate() != 0) {
        return 1;
    }
    puts("Hello, world!");
    return 0;
}
