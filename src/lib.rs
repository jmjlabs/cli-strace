use std::collections::BTreeMap;

#[cfg(feature = "wasm")]
pub mod wasm;

#[derive(Debug, Default, Clone)]
pub struct SyscallSummary {
    pub counts: BTreeMap<String, u64>,
}

impl SyscallSummary {
    pub fn record(&mut self, name: impl Into<String>) {
        *self.counts.entry(name.into()).or_insert(0) += 1;
    }

    pub fn format_table(&self) -> String {
        let mut entries: Vec<(&String, &u64)> = self.counts.iter().collect();
        entries.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));

        let mut out = String::new();
        out.push_str(&format!("{:>8}  {}\n", "CALLS", "SYSCALL"));
        out.push_str(&"-".repeat(28));
        out.push('\n');
        let mut total = 0u64;
        for (name, count) in entries {
            total += *count;
            out.push_str(&format!("{count:>8}  {name}\n"));
        }
        out.push_str(&"-".repeat(28));
        out.push('\n');
        out.push_str(&format!("{total:>8}  total\n"));
        out
    }
}

/// Maps common Linux x86_64 syscall numbers to human-readable names.
pub fn syscall_name_x86_64(nr: u64) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        4 => "stat",
        5 => "fstat",
        8 => "lseek",
        9 => "mmap",
        10 => "mprotect",
        11 => "munmap",
        12 => "brk",
        13 => "rt_sigaction",
        14 => "rt_sigprocmask",
        16 => "ioctl",
        21 => "access",
        22 => "pipe",
        32 => "dup",
        33 => "dup2",
        39 => "getpid",
        41 => "socket",
        42 => "connect",
        43 => "accept",
        49 => "bind",
        50 => "listen",
        56 => "clone",
        57 => "fork",
        59 => "execve",
        60 => "exit",
        61 => "wait4",
        62 => "kill",
        63 => "uname",
        72 => "fcntl",
        79 => "getcwd",
        80 => "chdir",
        87 => "unlink",
        89 => "readlink",
        102 => "getuid",
        104 => "getgid",
        158 => "arch_prctl",
        218 => "set_tid_address",
        231 => "exit_group",
        257 => "openat",
        262 => "newfstatat",
        273 => "set_robust_list",
        302 => "prlimit64",
        318 => "getrandom",
        334 => "rseq",
        _ => "unknown",
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod linux_tracer {
    use super::*;
    use std::ffi::CString;
    use std::io;
    use std::mem::MaybeUninit;

    pub fn trace_command(
        program: &str,
        args: &[String],
        summary_only: bool,
    ) -> io::Result<(i32, SyscallSummary)> {
        let mut summary = SyscallSummary::default();
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }

        if pid == 0 {
            // Child process: request tracing by parent and exec target command.
            unsafe {
                libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
                libc::raise(libc::SIGSTOP);
            }
            let c_prog = CString::new(program).unwrap();
            let mut c_args: Vec<CString> = Vec::with_capacity(args.len() + 1);
            c_args.push(c_prog.clone());
            for a in args {
                c_args.push(CString::new(a.as_str()).unwrap());
            }
            let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            unsafe {
                libc::execvp(c_prog.as_ptr(), ptrs.as_ptr());
                libc::_exit(127);
            }
        }

        // Parent tracer loop
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        unsafe {
            libc::ptrace(
                libc::PTRACE_SETOPTIONS,
                pid,
                0,
                libc::PTRACE_O_TRACESYSGOOD as libc::c_long,
            );
        }

        let mut entering = true;
        let mut exit_code = 0;

        loop {
            unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, 0) };
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                break;
            }
            if libc::WIFEXITED(status) {
                exit_code = libc::WEXITSTATUS(status);
                break;
            }
            if libc::WIFSIGNALED(status) {
                exit_code = 128 + libc::WTERMSIG(status);
                break;
            }

            if libc::WIFSTOPPED(status) && (libc::WSTOPSIG(status) == (libc::SIGTRAP | 0x80)) {
                let mut regs = MaybeUninit::<libc::user_regs_struct>::zeroed();
                let res = unsafe {
                    libc::ptrace(libc::PTRACE_GETREGS, pid, 0, regs.as_mut_ptr())
                };
                if res == 0 {
                    let regs = unsafe { regs.assume_init() };
                    let nr = regs.orig_rax;
                    let name = syscall_name_x86_64(nr);
                    if entering {
                        summary.record(name);
                    } else if !summary_only {
                        eprintln!(
                            "{name}({:#x}, {:#x}, {:#x}) = {}",
                            regs.rdi, regs.rsi, regs.rdx, regs.rax as i64
                        );
                    }
                    entering = !entering;
                }
            }
        }

        Ok((exit_code, summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_known_syscalls_and_formats_summary() {
        assert_eq!(syscall_name_x86_64(1), "write");
        assert_eq!(syscall_name_x86_64(59), "execve");
        assert_eq!(syscall_name_x86_64(99999), "unknown");

        let mut sum = SyscallSummary::default();
        sum.record("read");
        sum.record("write");
        sum.record("write");
        let table = sum.format_table();
        assert!(table.contains("write"));
        assert!(table.contains("3  total"));
    }
}
