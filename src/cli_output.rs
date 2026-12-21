//! Standard output for the one-shot commands (everything but `node`, which
//! has its own `say!`: a running node ignores a closed output and keeps
//! going).
//!
//! `println!` panics when standard output fails, a closed pipe included:
//! `bqpcoin params | head -3` printed a panic once `head` had its lines.
//! Every one-shot command writes through [`write_fmt`] instead, and sets at
//! dispatch what a failed write means for it ([`set`]):
//!
//! * [`Closed::Stop`], informational output (`params`, `demo`, `pow-bench`,
//!   `pow-quantum`, `difficulty-sim`): a reader that stopped early, such as
//!   `head`, ends the command quietly with exit 0, as it would end `cat`.
//! * [`Closed::Fail`], output that must arrive whole (a seed or key, a
//!   transaction, anything the wallet RPC returns, an import's result,
//!   qualification evidence): a closed output is an error, reported on
//!   standard error, with the command's failure exit code. Never a quiet
//!   success that could pass for delivery.
//!
//! Any other write error (a full disk, `/dev/full`) is reported and fails
//! under either rule: exit 1 for informational output, the command's code
//! otherwise. Each write is flushed, so no output is left in a buffer that
//! the exit would drop with its error unseen. No panic is caught or
//! suppressed: this only replaces the panicking write.

use std::fmt;
use std::io::{self, Write};
use std::sync::OnceLock;

/// What a failed write to standard output means for a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closed {
    /// Informational output: a closed pipe ends the command, exit 0,
    /// quietly; any other write error is exit 1.
    Stop,
    /// Output that must arrive whole: any failed write, a closed pipe
    /// included, is reported and exits with this code.
    Fail(i32),
}

static RULE: OnceLock<Closed> = OnceLock::new();

/// The default before [`set`]: a write that fails is an error.
const DEFAULT: Closed = Closed::Fail(1);

/// Set the command's rule, once, at dispatch. A second call is ignored.
pub fn set(rule: Closed) {
    let _ = RULE.set(rule);
}

/// The command's rule ([`DEFAULT`] if none was set).
pub fn rule() -> Closed {
    RULE.get().copied().unwrap_or(DEFAULT)
}

/// What a failed write does under `rule`: the exit code, and the message
/// for standard error (none: quiet).
pub fn on_error(rule: Closed, e: &io::Error) -> (i32, Option<String>) {
    let broken = e.kind() == io::ErrorKind::BrokenPipe;
    match rule {
        Closed::Stop if broken => (0, None),
        Closed::Stop => (
            1,
            Some(format!("error: couldn't write to standard output: {e}")),
        ),
        Closed::Fail(code) if broken => (
            code,
            Some(
                "error: standard output was closed before all of it was written: \
                 what was read may be incomplete"
                    .into(),
            ),
        ),
        Closed::Fail(code) => (
            code,
            Some(format!(
                "error: couldn't write to standard output ({e}): what was written may be incomplete"
            )),
        ),
    }
}

/// Write to standard output and flush; on a failure, exit as [`on_error`]
/// says for the command's rule.
pub fn write_fmt(args: fmt::Arguments) {
    let result = {
        let mut out = io::stdout().lock();
        out.write_fmt(args).and_then(|()| out.flush())
    };
    if let Err(e) = result {
        let (code, message) = on_error(rule(), &e);
        if let Some(m) = message {
            let _ = writeln!(io::stderr(), "{m}");
        }
        std::process::exit(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(kind: io::ErrorKind) -> io::Error {
        io::Error::new(kind, "test")
    }

    #[test]
    fn a_closed_pipe_is_quiet_only_for_informational_output() {
        assert_eq!(
            on_error(Closed::Stop, &err(io::ErrorKind::BrokenPipe)),
            (0, None)
        );
        for code in [1, 3] {
            let (c, m) = on_error(Closed::Fail(code), &err(io::ErrorKind::BrokenPipe));
            assert_eq!(c, code);
            assert!(m.unwrap().contains("closed"));
        }
    }

    #[test]
    fn other_write_errors_fail_under_either_rule() {
        for kind in [
            io::ErrorKind::StorageFull,
            io::ErrorKind::Other,
            io::ErrorKind::PermissionDenied,
        ] {
            let (c, m) = on_error(Closed::Stop, &err(kind));
            assert_eq!(c, 1);
            assert!(m.unwrap().contains("couldn't write"));
            let (c, m) = on_error(Closed::Fail(3), &err(kind));
            assert_eq!(c, 3);
            assert!(m.unwrap().contains("couldn't write"));
        }
    }

    #[test]
    fn without_a_rule_a_failed_write_is_an_error() {
        assert_eq!(DEFAULT, Closed::Fail(1));
    }
}
