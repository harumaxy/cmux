//! The guest scripts that wait for a sent turn to start and end, inside one `cloud exec`.

use super::*;

/// One wait for the turn a send started, inside one `cloud exec` (after [`GUEST_PRELUDE`]), in at most `slice`
/// seconds, then its `@@history` and `@@last`.
///
/// `acp wait` resolves at once while the session is `ready`, and a `--no-wait` send returns before its turn
/// starts (its delivery runs in the daemon's background), so a plain wait right after the send answered the turn
/// before it. Until a read showed the sent turn (`seen`), the script first blocks on `acp wait --until running`,
/// which resolves when the session's next turn is accepted, then waits for its end in what is left of `slice`.
/// That first wait's output (`@@started`: a status line when it resolved) and exit (`@@startedexit`) tell
/// [`waited_for_start`] whether the machine's CLI serves it; an older one refuses `--until running` at once and
/// the caller falls back to pausing between reads. Each `acp wait` blocks on the daemon's events, never a poll.
pub(in crate::cli) fn turn_wait_script(session: &str, slice: u64, seen: bool) -> String {
    if seen {
        turn_end_script(session, &slice.to_string())
    } else {
        format!(
            "e=$(( $(date +%s) + {slice} )); {}",
            start_then_end_script(session, &slice.to_string())
        )
    }
}

/// The send's own wait ([`send_prompt`]): [`turn_wait_script`] for a turn not seen yet, ending at the send exec's
/// `$e`, set by its first command, with `$s` the seconds left of it when the wait starts (at least one).
pub(super) fn sent_turn_wait_script(session: &str) -> String {
    start_then_end_script(session, "\"$s\"")
}

/// The wait for the sent turn to start in at most `first` seconds, then for its end before `$e`.
fn start_then_end_script(session: &str, first: &str) -> String {
    let sid = shell_quote(session);
    format!(
        "o=$(\"$c\" acp wait {sid} --timeout {first} --until running 2>/dev/null); \
         echo \"@@startedexit $?\"; echo @@started; printf '%s\\n' \"$o\" | head -c 512; \
         s=$(( e - $(date +%s) )); [ \"$s\" -ge 1 ] || s=1; {}",
        turn_end_script(session, "\"$s\"")
    )
}

/// The wait for the turn's end in at most `timeout` seconds, then its `@@history` and `@@last`.
fn turn_end_script(session: &str, timeout: &str) -> String {
    let sid = shell_quote(session);
    format!(
        "\"$c\" acp wait {sid} --timeout {timeout} >/dev/null 2>&1; \
         echo \"@@wait $?\"; echo @@history; \"$c\" acp history {sid} --json -n 1 2>&1; \
         echo @@last; \"$c\" acp last {sid} --json 2>&1; echo \"@@lastexit $?\""
    )
}
