use wasm_bindgen::prelude::*;

use crate::{SyscallSummary, syscall_name_x86_64};

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Replays a simulated Linux x86_64 syscall trace using `cli-strace`'s `SyscallSummary` and syscall table.
#[wasm_bindgen]
pub fn simulate_trace(preset: &str, summary_only: bool) -> String {
    let events: Vec<(u64, &str, &str)> = match preset {
        "ls" => vec![
            (59, "\"/bin/ls\", [\"ls\"], envp", "0"),
            (12, "NULL", "0x55a1c0000000"),
            (257, "AT_FDCWD, \".\", O_RDONLY|O_DIRECTORY", "3"),
            (5, "3, {st_mode=S_IFDIR|0755}", "0"),
            (0, "3, buf, 4096", "128"),
            (1, "1, \"README.md  src\\n\", 15", "15"),
            (3, "3", "0"),
            (231, "0", "?"),
        ],
        "cat" => vec![
            (59, "\"/bin/cat\", [\"cat\", \"notes.txt\"], envp", "0"),
            (257, "AT_FDCWD, \"notes.txt\", O_RDONLY", "3"),
            (5, "3, {st_mode=S_IFREG|0644, st_size=42}", "0"),
            (
                9,
                "NULL, 131072, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS",
                "0x7f1000",
            ),
            (0, "3, 0x7f1000, 131072", "42"),
            (1, "1, \"hello world\\n\", 42", "42"),
            (0, "3, 0x7f1000, 131072", "0"),
            (3, "3", "0"),
            (11, "0x7f1000, 131072", "0"),
            (231, "0", "?"),
        ],
        "curl" => vec![
            (
                59,
                "\"/usr/bin/curl\", [\"curl\", \"https://example.com\"], envp",
                "0",
            ),
            (41, "AF_INET, SOCK_STREAM, IPPROTO_TCP", "3"),
            (42, "3, {sin_family=AF_INET, sin_port=htons(443)}", "0"),
            (1, "3, \"GET / HTTP/1.1\\r\\n\", 78", "78"),
            (0, "3, buf, 8192", "1256"),
            (1, "1, \"<!doctype html>...\", 1256", "1256"),
            (3, "3", "0"),
            (231, "0", "?"),
        ],
        _ => vec![
            (59, "\"/bin/echo\", [\"echo\", \"hello\"], envp", "0"),
            (12, "NULL", "0x55a1c0000000"),
            (158, "ARCH_SET_FS, 0x7f9a00", "0"),
            (1, "1, \"hello\\n\", 6", "6"),
            (3, "1", "0"),
            (231, "0", "?"),
        ],
    };

    let mut summary = SyscallSummary::default();
    let mut trace_lines = Vec::new();
    for (nr, args, ret) in &events {
        let name = syscall_name_x86_64(*nr);
        summary.record(name);
        if !summary_only {
            trace_lines.push(format!("[nr={nr:>3}] {name}({args}) = {ret}"));
        }
    }

    let mut out = String::new();
    if !summary_only {
        out.push_str(&trace_lines.join("\n"));
        out.push_str("\n\n");
    }
    out.push_str(&summary.format_table());

    format!(
        "{{\"calls\":{},\"unique\":{},\"output\":\"{}\"}}",
        events.len(),
        summary.counts.len(),
        escape_json(&out)
    )
}

/// Looks up a Linux x86_64 syscall name by its numeric ID.
#[wasm_bindgen]
pub fn lookup_syscall(nr: u32) -> String {
    syscall_name_x86_64(nr as u64).to_string()
}
