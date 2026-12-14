# cli-strace

A Linux `x86_64` system call tracer implemented in Rust directly over `libc::ptrace(2)`. Intercepts syscall entry and exit stops, decodes CPU register arguments (`orig_rax`, `rdi`, `rsi`, `rdx`, `rax`), and produces either live per-call traces or `-c` frequency summary tables.

---

## Architecture

```text
  cli-strace [-c] <cmd> [args]
                |
                v
           [ fork(2) ]
         /             \
   Child Process       Parent Tracer
   PTRACE_TRACEME      waitpid(child) -> PTRACE_SETOPTIONS(O_TRACESYSGOOD)
   raise(SIGSTOP)      loop:
   execvp(cmd, args)     PTRACE_SYSCALL -> waitpid()
                         on SIGTRAP | 0x80:
                           PTRACE_GETREGS -> decode orig_rax, rdi, rsi, rdx, rax
                           record into SyscallSummary / print to stderr
```

---

## Module Responsibilities

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | `x86_64` syscall table, `SyscallSummary` aggregator, and `linux_tracer::trace_command` (`ptrace` loop). |
| `src/main.rs` | `clap` CLI (`-c`, trailing command args) and platform guard. |
| `tests/cli.rs` | CLI verification + live `cli-strace -c true` test on Linux `x86_64` (including GitHub Actions CI). |

---

## Design Decisions & Trade-Offs

- **`PTRACE_O_TRACESYSGOOD` Bitmask:** Sets bit 7 (`SIGTRAP | 0x80`) on syscall stops so the tracer unambiguously distinguishes genuine syscall traps from ordinary `SIGTRAP` signals.
- **Entry/Exit Pairing:** Every syscall triggers two stops—entry (before kernel execution) and exit (when `rax` holds the return value). Toggling `entering: bool` logs arguments alongside the final return code on exit.
- **Zero-Overhead `libc` Bindings:** Calls `fork`, `execvp`, `waitpid`, and `ptrace` directly without C wrapper libraries.

---

## Complexity & Performance Profile

| Metric | Complexity / Value | Notes |
| --- | --- | --- |
| Syscall Lookup | `O(1)` | Direct integer match over Linux `x86_64` ABI numbers. |
| Summary Aggregation | `O(S log S)` | `S` distinct syscalls sorted by call frequency at exit. |

---

## Usage & Testing

```bash
cargo build --release
./target/release/cli-strace ls -la
./target/release/cli-strace -c echo "hello"

make test && make lint
```

---

## Key Engineering Learnings

- **Linux `x86_64` Syscall Register ABI:** The kernel preserves the syscall number in `orig_rax` because `rax` is overwritten with `-ENOSYS` on entry and the return value on exit.
- **Stderr for Diagnostics Keeps Stdout Clean:** Emitting traces to stderr ensures the traced child's stdout remains uncorrupted in shell pipelines.
