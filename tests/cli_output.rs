//! A one-shot command whose standard output fails (`bqpcoin::cli_output`):
//! informational output stops quietly when its reader closes; output that
//! must arrive whole (a seed, an RPC result, qualification evidence) fails
//! with the command's failure code; any other write error fails; and
//! nothing panics. The node, which ignores a closed output and keeps
//! running, is tested in `node_lifecycle.rs`
//! (`a_node_whose_output_is_closed_keeps_running`).

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_bqpcoin");

/// Run `bqpcoin ARGS` with its standard output a pipe whose read end is
/// already closed: every write fails with a broken pipe, whatever the
/// timing (no reader racing the writer).
fn closed_output(cmd: &mut Command) -> Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    cmd.stdout(writer).stderr(Stdio::piped()).output().unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn no_panic(out: &Output) {
    let e = stderr(out);
    assert!(!e.contains("panicked"), "a panic: {e}");
    assert_ne!(out.status.code(), Some(101), "a panic's exit code: {e}");
}

/// The case that showed the panic, as written in a shell: `head` takes its
/// lines and exits; under `pipefail` the pipeline still succeeds.
#[test]
fn params_piped_to_head_is_quiet_and_succeeds() {
    let out = Command::new("bash")
        .args(["-o", "pipefail", "-c", &format!("'{BIN}' params | head -3")])
        .output()
        .unwrap();
    no_panic(&out);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 3);
    assert_eq!(stderr(&out), "");
}

/// Informational commands, their output closed before they write: exit 0,
/// nothing on standard error.
#[test]
fn informational_output_stops_quietly_when_its_reader_is_gone() {
    for args in [
        &["params"][..],
        &["pow-quantum"],
        &["difficulty-sim", "--compare"],
    ] {
        let out = closed_output(Command::new(BIN).args(args));
        no_panic(&out);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert_eq!(stderr(&out), "", "{args:?}");
    }
}

/// A new seed that couldn't be written is never a success.
#[test]
fn a_seed_that_was_not_delivered_fails() {
    let out = closed_output(Command::new(BIN).arg("keygen"));
    no_panic(&out);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("closed before all of it was written"),
        "{}",
        stderr(&out)
    );
}

/// Errors other than a closed pipe are reported and fail, under either
/// rule (`/dev/full`: no space left on the device).
#[cfg(target_os = "linux")]
#[test]
fn other_write_errors_are_reported_and_fail() {
    for (args, code) in [
        (&["params"][..], 1),
        (&["pow-quantum"], 1),
        (&["keygen"], 1),
    ] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out = Command::new(BIN)
            .args(args)
            .stdout(full)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        no_panic(&out);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("couldn't write to standard output"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

/// Qualification evidence whose table couldn't be written: exit 3, no
/// verdict, never a pass or a fail that could be read as one.
#[test]
fn qualification_with_its_output_closed_gives_no_verdict() {
    let dir = temp("qualify");
    let out = closed_output(
        Command::new(BIN)
            .args([
                "qualify-block",
                "--max-inputs",
                "2",
                "--scenario",
                "192s",
                "--dir",
            ])
            .arg(&dir),
    );
    no_panic(&out);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("closed before all of it was written"),
        "{}",
        stderr(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn temp(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-out-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Node(Child, PathBuf);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn node() -> Node {
    let dir = temp("node");
    let mut child = Command::new(BIN)
        .args([
            "node",
            "--listen",
            "127.0.0.1:0",
            "--rpc",
            "127.0.0.1:0",
            "--max-outbound",
            "0",
        ])
        .arg("--datadir")
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert!(
        lines
            .by_ref()
            .map(|l| l.unwrap())
            .any(|l| l.starts_with("rpc")),
        "the node printed its RPC address"
    );
    std::thread::spawn(move || for _ in lines {});
    Node(child, dir)
}

fn client(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args)
        .arg("--datadir")
        .arg(dir)
        .env("BQPCOIN_PASSPHRASE", "a long passphrase");
    c
}

/// The wallet's seed, or any RPC result, that couldn't be written fails
/// with the client's failure code: the caller never takes it as delivered.
#[test]
fn a_wallet_result_that_was_not_delivered_fails() {
    let n = node();
    let made = client(&n.1, &["wallet", "create"]).output().unwrap();
    assert!(made.status.success(), "{}", stderr(&made));
    let unlocked = client(&n.1, &["wallet", "unlock", "600"]).output().unwrap();
    assert!(unlocked.status.success(), "{}", stderr(&unlocked));
    for args in [&["wallet", "seed"][..], &["rpc", "getinfo"]] {
        let out = closed_output(&mut client(&n.1, args));
        no_panic(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("closed before all of it was written"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    // Delivered normally, the same seed is printed.
    let seed = client(&n.1, &["wallet", "seed"]).output().unwrap();
    assert!(seed.status.success(), "{}", stderr(&seed));
    assert!(!seed.stdout.is_empty());
}
