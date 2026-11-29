use std::time::Duration;

use cmux_cloud_start_core::machine_bootstrap::ExecAnswer;

use super::*;

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|w| (*w).to_owned()).collect()
}

/// A VM that runs each step with `sh` in a home of its own, with no `acpmux`, `claude` or
/// `codex` on its PATH: the reading after the logout decides, as on a VM whose CLI is gone.
struct ShellVm {
    home: tempfile::TempDir,
}

impl Guest for ShellVm {
    fn write(&mut self, _: &str, _: &[u8], _: u32) -> Result<(), String> {
        Err("not used".into())
    }

    fn exec(&mut self, command: &str) -> Result<ExecAnswer, String> {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .env_clear()
            .env("HOME", self.home.path())
            .env("PATH", "/usr/bin:/bin")
            .output()
            .map_err(|e| e.to_string())?;
        Ok(ExecAnswer {
            exit_code: i64::from(out.status.code().unwrap_or(1)),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn pause(&mut self, _: Duration) {}
}

fn put(vm: &ShellVm, path: &str, text: &str) {
    let path = vm.home.path().join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_bare_logout_signs_out_every_agent_and_one_agent_only_that_one() {
    let all = parse(&words(&["vm_a"])).unwrap();
    assert_eq!(all, Args { vm_id: "vm_a".into(), agents: ALL.to_vec() });
    let one = parse(&words(&["--agent", "codex", "vm_a", "--agent=codex"])).unwrap();
    assert_eq!(one.agents, [Agent::Codex]);
    assert!(parse(&words(&["vm_a", "--agent", "grok"])).unwrap_err().contains("grok"));
    assert!(parse(&words(&[])).is_err(), "a VM is required");
    assert!(parse(&words(&["vm_a", "vm_b"])).is_err());
    assert!(parse(&words(&["vm_a", "--force"])).is_err());
}

#[test]
fn a_login_still_there_after_the_logout_is_never_reported_signed_out() {
    // No CLI on this VM answers, so Claude's and Codex's logins stay: the reading says so.
    let mut vm = ShellVm { home: tempfile::tempdir().unwrap() };
    put(&vm, ".claude/.credentials.json", "{}");
    put(&vm, ".codex/auth.json", "{}");
    let done = sign_out(&mut vm, &[Agent::Claude, Agent::Codex]);
    assert!(done.iter().all(|(_, out)| matches!(out, Ok(false))), "{done:?}");
    let (value, ok) = answer("vm_a", &done);
    assert!(!ok);
    assert_eq!(value["agents"][0]["signedOut"], false);
    assert!(lines("vm_a", &done)[0].contains("still signed in"));
}

#[test]
fn a_vm_with_no_login_is_signed_out() {
    let mut vm = ShellVm { home: tempfile::tempdir().unwrap() };
    let done = sign_out(&mut vm, &ALL);
    let (value, ok) = answer("vm_a", &done);
    assert!(ok, "{value}");
}

#[test]
fn gemini_loses_its_key_and_keeps_its_other_settings() {
    let mut vm = ShellVm { home: tempfile::tempdir().unwrap() };
    put(&vm, ".gemini/.env", "GEMINI_API_KEY=abc\nexport GOOGLE_API_KEY=def\nGEMINI_MODEL=x\n");
    put(&vm, ".gemini/oauth_creds.json", "{}");
    let done = sign_out(&mut vm, &[Agent::Gemini]);
    assert!(matches!(done[0].1, Ok(true)), "{done:?}");
    let env = std::fs::read_to_string(vm.home.path().join(".gemini/.env")).unwrap();
    assert_eq!(env, "GEMINI_MODEL=x\n");
    assert!(!vm.home.path().join(".gemini/oauth_creds.json").exists());
}

#[test]
fn every_step_runs_the_clis_own_logout_before_it_reads() {
    for agent in ALL {
        let step = agent.step();
        let read = step.find("test ! -e").unwrap();
        assert!(step.find(agent.logout()).unwrap() < read, "{step}");
    }
    assert!(Agent::Claude.step().contains("claude auth logout"));
    assert!(Agent::Codex.step().contains("codex logout"));
}

#[test]
fn the_verb_says_it_needs_autocloud() {
    assert!(OFF.contains("cloud") && OFF.contains("autoCloud"));
    assert!(HELP.starts_with("cmux vm logout VM"));
}
