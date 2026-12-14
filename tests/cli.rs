use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn prints_help_and_traces_on_linux_x86_64() {
    Command::cargo_bin("cli-strace")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("ptrace(2)"));

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Command::cargo_bin("cli-strace")
            .unwrap()
            .args(["-c", "true"])
            .assert()
            .success()
            .stderr(predicate::str::contains("SYSCALL").and(predicate::str::contains("total")));
    }
}
