use std::process::ExitCode;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "cli-strace",
    version,
    about = "Linux x86_64 system call tracer using ptrace(2)"
)]
struct Cli {
    /// Print a summary table of syscall counts instead of per-call trace lines
    #[arg(short = 'c', long = "summary-only")]
    summary_only: bool,

    /// Command and arguments to trace
    #[arg(required = true, trailing_var_arg = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let program = &cli.command[0];
        let args = &cli.command[1..];
        match cli_strace::linux_tracer::trace_command(program, args, cli.summary_only) {
            Ok((code, summary)) => {
                if cli.summary_only {
                    eprint!("{}", summary.format_table());
                }
                ExitCode::from(code as u8)
            }
            Err(err) => {
                eprintln!("cli-strace: {err}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = cli;
        eprintln!("cli-strace: ptrace(2) syscall tracing is supported on Linux x86_64.");
        ExitCode::FAILURE
    }
}
