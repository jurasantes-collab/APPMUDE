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

    pid_t child = fork();
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execvp(argv[1], &argv[1]);
        return 1;
    }

    int status;
    waitpid(child, &status, 0);
    ptrace(PTRACE_SETOPTIONS, child, 0,
           PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK);
    ptrace(PTRACE_SYSCALL, child, 0, 0);

    unsigned long uts_addrs[65536] = {0};
    int in_syscall[65536] = {0};

    while (1) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid <= 0) break;
        if (WIFEXITED(status) || WIFSIGNALED(status)) continue;

        int sig = 0;
        if (WIFSTOPPED(status)) {
            int stopsig = WSTOPSIG(status);
            if (stopsig == (SIGTRAP | 0x80)) {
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
                int idx = pid & 0xFFFF;
                if (!in_syscall[idx]) {
                    if (syscall_num == SYS_UNAME) {
                        uts_addrs[idx] = arg0;
                    }
                    in_syscall[idx] = 1;
                } else {
                    if (syscall_num == SYS_UNAME && uts_addrs[idx] != 0) {
                        write_string(pid, uts_addrs[idx] + 130, "4.4.111-17652412");
                        uts_addrs[idx] = 0;
                    }
                    in_syscall[idx] = 0;
                }
            } else if (stopsig != SIGTRAP && stopsig != SIGSTOP) {
                sig = stopsig;
            }
        }
        ptrace(PTRACE_SYSCALL, pid, 0, sig);
    }
    return 0;
}
