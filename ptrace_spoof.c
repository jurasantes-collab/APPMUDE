#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/uio.h>
#include <linux/elf.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

#if defined(__aarch64__)
  #define SYS_UNAME 160
#elif defined(__arm__)
  #define SYS_UNAME 122
#endif

void write_string(pid_t pid, unsigned long addr, const char *str) {
    size_t len = strlen(str) + 1;
    for (size_t i = 0; i < len; i += sizeof(long)) {
        long val = 0;
        size_t copy_len = (len - i < sizeof(long)) ? (len - i) : sizeof(long);
        memcpy(&val, str + i, copy_len);
        ptrace(PTRACE_POKEDATA, pid, addr + i, val);
    }
}

int main(int argc, char *argv[]) {
    if (argc < 2) return 1;
    pid_t pid = atoi(argv[1]);

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) return 1;
    waitpid(pid, NULL, 0);
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD);

    int in_syscall = 0;
    unsigned long uts_addr = 0;

    while (1) {
        ptrace(PTRACE_SYSCALL, pid, 0, 0);
        int status;
        if (waitpid(pid, &status, 0) <= 0) break;
        if (WIFEXITED(status)) break;

        if (WIFSTOPPED(status) && (WSTOPSIG(status) & 0x80)) {
#if defined(__aarch64__)
            struct user_pt_regs regs;
            struct iovec io = { .iov_base = &regs, .iov_len = sizeof(regs) };
            ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &io);
            unsigned long syscall_num = regs.regs[8];
            unsigned long arg0 = regs.regs[0];
#elif defined(__arm__)
            struct pt_regs regs;
            ptrace(PTRACE_GETREGS, pid, NULL, &regs);
            unsigned long syscall_num = regs.ARM_r7;
            unsigned long arg0 = regs.ARM_r0;
#endif
            if (!in_syscall) {
                if (syscall_num == SYS_UNAME) {
                    uts_addr = arg0;
                }
                in_syscall = 1;
            } else {
                if (syscall_num == SYS_UNAME && uts_addr != 0) {
                    write_string(pid, uts_addr + 130, "4.4.111-17652412");
                    uts_addr = 0;
                }
                in_syscall = 0;
            }
        }
    }
    return 0;
}
