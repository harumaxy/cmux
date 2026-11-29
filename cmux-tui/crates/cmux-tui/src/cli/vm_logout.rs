//! `cmux vm logout VM [--agent claude|codex|gemini]...`: sign the person's agent VM out of its
//! harness logins, the break-glass for a login that should not stay there (Leo, 2026-11-29:
//! "the user can also have a few break glass in case of emergency type things"). Behind the
//! hidden setting `cloud.autoCloud` (default off), as all of AutoCloud's first run is.
//!
//! A login lives only on the agent VM, made there by the provider's own sign-in run by the
//! unmodified CLI (RFD 0144; cmuxterm-hq docs/findings/2026-11-29-autocloud-first-run-cases.md,
//! gap G4). cmux never holds it, so cmux cannot sign it out either: this asks the VM to, over the
//! VM API's exec ([`Guest`]). Each agent's step runs that CLI's own logout through the VM's
//! daemon (`acpmux account sign-out`, which also marks the chats on that login), the CLI itself
//! when the daemon has no such account, and then reads whether the login files are gone. What
//! the person sees is that reading, never the logout's own exit: a CLI that says "not signed in"
//! and leaves nothing behind is signed out; one that says yes and leaves a file is not.
//!
//! Gemini signs in with an API key only (`agent_login.rs`): its sign-out takes the key out of
//! the Gemini CLI's `.env` (the other lines stay) and removes a leftover `oauth_creds.json`.

#[cfg(test)]
#[path = "vm_logout_tests.rs"]
mod tests;

use serde_json::{Value, json};

use super::vm_bootstrap::Guest;

pub(super) const HELP: &str = "\
cmux vm logout VM [--agent claude|codex|gemini]... [--json]

Signs VM, your agent VM, out of its agents' logins: each CLI's own logout runs there, then
cmux reads that the login is gone. With no --agent, all three. New chats on VM ask you to
sign in again. Your cmux sign-in and the VM itself stay.

Needs AutoCloud on (`\"cloud\": {\"autoCloud\": true}` in your settings).
";

/// The setting this verb stays behind.
pub(super) const OFF: &str = "cmux vm logout needs AutoCloud, which is off: set \
`\"cloud\": {\"autoCloud\": true}` in your settings first";

/// An agent whose login lives on the agent VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Agent {
    Claude,
    Codex,
    Gemini,
}

/// Every agent, the order a bare `cmux vm logout` signs them out in.
pub(super) const ALL: [Agent; 3] = [Agent::Claude, Agent::Codex, Agent::Gemini];

impl Agent {
    pub(super) fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
            Agent::Gemini => "gemini",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        ALL.into_iter().find(|agent| agent.name() == word)
    }

    /// The VM-side command: the logout, its own output dropped, then the reading that decides
    /// (exit 0: no login left).
    pub(super) fn step(self) -> String {
        format!("{} >/dev/null 2>&1; {}", self.logout(), self.gone())
    }

    /// The CLI's own logout, through the VM's daemon first (`claude-login` and `codex-login` are
    /// its built-in accounts' ids, `server/accounts.rs`, `routes.rs`).
    fn logout(self) -> &'static str {
        match self {
            Agent::Claude => "acpmux account sign-out claude-login || claude auth logout",
            Agent::Codex => "acpmux account sign-out codex-login || codex logout",
            Agent::Gemini => {
                "d=\"${GEMINI_CLI_HOME:-$HOME}/.gemini\"; \
                 if [ -f \"$d/.env\" ]; then \
                 grep -vE '^[[:space:]]*(export[[:space:]]+)?(GEMINI|GOOGLE)_API_KEY=' \"$d/.env\" > \"$d/.env.cmux-logout\"; \
                 cat \"$d/.env.cmux-logout\" > \"$d/.env\"; rm -f \"$d/.env.cmux-logout\"; \
                 fi; \
                 rm -f \"$d/oauth_creds.json\""
            }
        }
    }

    /// Exits 0 only when no login of this agent is left on the VM.
    fn gone(self) -> &'static str {
        match self {
            Agent::Claude => "test ! -e \"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/.credentials.json\"",
            Agent::Codex => "test ! -e \"${CODEX_HOME:-$HOME/.codex}/auth.json\"",
            Agent::Gemini => {
                "d=\"${GEMINI_CLI_HOME:-$HOME}/.gemini\"; \
                 test ! -e \"$d/oauth_creds.json\" && \
                 ! grep -qE '^[[:space:]]*(export[[:space:]]+)?(GEMINI|GOOGLE)_API_KEY=' \"$d/.env\" 2>/dev/null"
            }
        }
    }
}

/// What `cmux vm logout` was asked.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Args {
    pub(super) vm_id: String,
    pub(super) agents: Vec<Agent>,
}

/// `VM [--agent A]...` (`--agent=A` too; repeats once each, in the order given).
pub(super) fn parse(tail: &[String]) -> Result<Args, String> {
    let mut vm_id = None;
    let mut agents = Vec::new();
    let mut words = tail.iter();
    while let Some(word) = words.next() {
        let value = if word == "--agent" {
            Some(words.next().ok_or("--agent needs claude, codex or gemini")?.as_str())
        } else {
            word.strip_prefix("--agent=")
        };
        if let Some(value) = value {
            let agent = Agent::parse(value)
                .ok_or_else(|| format!("--agent {value}: one of claude, codex, gemini"))?;
            if !agents.contains(&agent) {
                agents.push(agent);
            }
        } else if word.starts_with('-') {
            return Err(format!("{word}: not an option of cmux vm logout"));
        } else if vm_id.replace(word.clone()).is_some() {
            return Err("cmux vm logout takes one VM".into());
        }
    }
    let vm_id = vm_id.ok_or("cmux vm logout VM: name your agent VM")?;
    Ok(Args { vm_id, agents: if agents.is_empty() { ALL.to_vec() } else { agents } })
}

/// Runs each agent's step on the VM. Ok: whether each is signed out now.
pub(super) fn sign_out(
    guest: &mut dyn Guest,
    agents: &[Agent],
) -> Vec<(Agent, Result<bool, String>)> {
    agents
        .iter()
        .map(|&agent| (agent, guest.exec(&agent.step()).map(|ran| ran.exit_code == 0)))
        .collect()
}

/// The answer: `ok` only when every agent asked is signed out.
pub(super) fn answer(vm_id: &str, done: &[(Agent, Result<bool, String>)]) -> (Value, bool) {
    let ok = done.iter().all(|(_, out)| matches!(out, Ok(true)));
    let agents: Vec<Value> = done
        .iter()
        .map(|(agent, out)| match out {
            Ok(signed_out) => json!({"agent": agent.name(), "signedOut": signed_out}),
            Err(why) => json!({"agent": agent.name(), "signedOut": false, "error": why}),
        })
        .collect();
    (json!({"ok": ok, "vm": vm_id, "agents": agents}), ok)
}

/// One line per agent for a person.
pub(super) fn lines(vm_id: &str, done: &[(Agent, Result<bool, String>)]) -> Vec<String> {
    done.iter()
        .map(|(agent, out)| match out {
            Ok(true) => format!("{}: signed out of {vm_id}", agent.name()),
            Ok(false) => {
                format!("{}: still signed in on {vm_id} (its login is still there)", agent.name())
            }
            Err(why) => format!("{}: could not reach {vm_id} ({why})", agent.name()),
        })
        .collect()
}

pub(super) fn run(tail: &[String], json_output: bool, env: &dyn Fn(&str) -> Option<String>) -> i32 {
    let fail = |message: &str, code| {
        if json_output {
            println!("{}", json!({"ok": false, "error": message}));
        } else {
            eprintln!("cmux: {message}");
        }
        code
    };
    if tail.iter().any(|w| matches!(w.as_str(), "-h" | "--help" | "help")) {
        print!("{HELP}");
        return 0;
    }
    if !acpmux::fork_place::enabled() {
        return fail(OFF, 2);
    }
    let args = match parse(tail) {
        Ok(args) => args,
        Err(message) => return fail(&message, 2),
    };
    let done = match super::vm_tailnet::with_guest(&args.vm_id, env, |guest| {
        Ok(sign_out(guest, &args.agents))
    }) {
        Ok(done) => done,
        Err(message) => return fail(&message, 1),
    };
    let (value, ok) = answer(&args.vm_id, &done);
    if json_output {
        println!("{value}");
    } else {
        for line in lines(&args.vm_id, &done) {
            println!("{line}");
        }
    }
    if ok { 0 } else { 1 }
}
