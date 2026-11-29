//! `cmux-vmd fleet`: read many hosts' counted capacity and answer placement or fill ([`crate::place`]).
//!
//! ```text
//! cmux-vmd fleet fill  [--host NAME=ORIGIN]... [--token-file PATH] [--capacity-file PATH]... [--class VxG]... [--min-spare N] [--max-age-s N]
//! cmux-vmd fleet place VxG [same flags]
//! ```
//!
//! `--host` reads `ORIGIN/v1/capacity` with the bearer token in `--token-file` (one token for every host,
//! or `NAME=ORIGIN@PATH` for a host with its own). `--capacity-file` reads saved `vmd-capacity/v1` records
//! (one object or an array), so a caller that already holds them (a fleet reconciler over ssh) needs no
//! token. A host that does not answer, or whose record is older than `--max-age-s` (default 120), counts
//! as not accepting and says why on stderr; one dead host never stops the read.
//!
//! `fill` prints one `vmd-fill/v1` record per class as a JSON array. `place` prints one `vmd-place/v1`
//! decision: `{"schema","class","decision":"place","host"}` or `{"decision":"overflow","reason","tiers"}`.
//! Exit status 0 either way: overflow is an answer, not an error.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::place::{self, CAPACITY_SCHEMA, Class, HostCapacity, Policy};

#[derive(Debug, Default)]
struct Args {
    verb: String,
    place_class: Option<Class>,
    hosts: Vec<(String, String, Option<PathBuf>)>,
    token_file: Option<PathBuf>,
    capacity_files: Vec<PathBuf>,
    classes: Vec<Class>,
    min_spare: u64,
    max_age_s: u64,
}

const USAGE: &str = "usage: cmux-vmd fleet fill|place VxG [--host NAME=ORIGIN[@TOKEN_FILE]]... [--token-file PATH] [--capacity-file PATH]... [--class VxG]... [--min-spare N] [--max-age-s N]";

fn parse(args: impl IntoIterator<Item = String>) -> Result<Args> {
    let mut a = Args { min_spare: 1, max_age_s: 120, ..Args::default() };
    let mut it = args.into_iter();
    a.verb = it.next().context(USAGE)?;
    match a.verb.as_str() {
        "fill" => {}
        "place" => {
            let c = it.next().context(USAGE)?;
            a.place_class = Some(Class::parse(&c).with_context(|| format!("class {c}: want VxG, like 2x4"))?);
        }
        "-h" | "--help" => bail!("{USAGE}"),
        other => bail!("unknown fleet verb {other}\n{USAGE}"),
    }
    while let Some(flag) = it.next() {
        let value = it.next().with_context(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--host" => {
                let (name, rest) = value.split_once('=').with_context(|| format!("--host {value}: want NAME=ORIGIN"))?;
                let (origin, token) = match rest.rsplit_once('@') {
                    Some((o, t)) if !t.contains('/') || t.starts_with('/') || t.starts_with('.') => {
                        (o.to_owned(), Some(PathBuf::from(t)))
                    }
                    _ => (rest.to_owned(), None),
                };
                a.hosts.push((name.to_owned(), origin.trim_end_matches('/').to_owned(), token));
            }
            "--token-file" => a.token_file = Some(value.into()),
            "--capacity-file" => a.capacity_files.push(value.into()),
            "--class" => a.classes.push(Class::parse(&value).with_context(|| format!("class {value}: want VxG"))?),
            "--min-spare" => a.min_spare = value.parse()?,
            "--max-age-s" => a.max_age_s = value.parse()?,
            other => bail!("unknown flag {other}\n{USAGE}"),
        }
    }
    if a.hosts.is_empty() && a.capacity_files.is_empty() {
        bail!("name at least one --host or --capacity-file\n{USAGE}");
    }
    if a.classes.is_empty() {
        a.classes = Class::defaults();
    }
    Ok(a)
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// One `vmd-capacity/v1` object or an array of them.
pub fn parse_capacities(text: &str) -> Result<Vec<HostCapacity>> {
    let v: serde_json::Value = serde_json::from_str(text)?;
    let list = match v {
        serde_json::Value::Array(a) => a,
        one => vec![one],
    };
    list.into_iter()
        .map(|v| {
            let h: HostCapacity = serde_json::from_value(v)?;
            if h.schema != CAPACITY_SCHEMA {
                bail!("{}: schema {}, want {CAPACITY_SCHEMA}", h.host, h.schema);
            }
            Ok(h)
        })
        .collect()
}

/// A host that could not be read, kept in the set as not accepting so the fill record still lists it.
fn unread(name: &str) -> HostCapacity {
    HostCapacity {
        schema: CAPACITY_SCHEMA.to_owned(),
        host: name.to_owned(),
        at_unix_ms: 0,
        accepting: false,
        mem_total_mib: 0,
        reserve_mib: 0,
        max_mem_mib: 0,
        committed_mib: 0,
        vcpus_total: 0,
        vcpus_committed: 0,
        machines_running: 0,
        machines_paused: 0,
        net_slots_free: 0,
    }
}

/// Stale records stop accepting: placement never trusts an old free-memory number.
pub fn age_out(hosts: &mut [HostCapacity], now_ms: u64, max_age_s: u64) {
    for h in hosts.iter_mut().filter(|h| h.accepting) {
        if now_ms.saturating_sub(h.at_unix_ms) > max_age_s * 1000 {
            eprintln!("cmux-vmd fleet: {}: record is {} s old, past {max_age_s} s: not placing on it", h.host,
                now_ms.saturating_sub(h.at_unix_ms) / 1000);
            h.accepting = false;
        }
    }
}

async fn read_host(client: &reqwest::Client, name: &str, origin: &str, token: &str) -> Result<HostCapacity> {
    let r = client
        .get(format!("{origin}/v1/capacity"))
        .bearer_auth(token)
        .send()
        .await
        .with_context(|| format!("GET {origin}/v1/capacity"))?;
    let status = r.status();
    if !status.is_success() {
        bail!("GET {origin}/v1/capacity: HTTP {status}");
    }
    let mut h: HostCapacity = r.json().await.context("vmd-capacity/v1 body")?;
    // The fleet's name wins over the host's own hostname, so the fill record matches the registry.
    h.host = name.to_owned();
    Ok(h)
}

fn read_token(p: &PathBuf) -> Result<String> {
    Ok(std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?.trim().to_owned())
}

pub async fn run(args: impl IntoIterator<Item = String>) -> Result<()> {
    let a = parse(args)?;
    let mut hosts: Vec<HostCapacity> = Vec::new();
    for f in &a.capacity_files {
        let text = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
        hosts.extend(parse_capacities(&text).with_context(|| f.display().to_string())?);
    }
    if !a.hosts.is_empty() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = cmux_egress::client_builder("cmux_vmd::fleet")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .context("http client")?;
        let shared = a.token_file.as_ref().map(read_token).transpose()?;
        let reads = a.hosts.iter().map(|(name, origin, tf)| {
            let client = &client;
            let shared = shared.clone();
            async move {
                cmux_egress::allow_named(origin);
                let token = match tf {
                    Some(p) => read_token(p),
                    None => shared.context("no --token-file for this host"),
                };
                let got = match token {
                    Ok(t) => read_host(client, name, origin, &t).await,
                    Err(e) => Err(e),
                };
                got.unwrap_or_else(|e| {
                    eprintln!("cmux-vmd fleet: {name}: {e:#}: not placing on it");
                    unread(name)
                })
            }
        });
        let mut read = Vec::new();
        for r in reads {
            read.push(r.await);
        }
        hosts.extend(read);
    }
    let now = now_ms();
    age_out(&mut hosts, now, a.max_age_s);
    let policy = Policy { min_spare: a.min_spare.max(1) };
    let out = match &a.place_class {
        Some(class) => {
            let mut v = serde_json::to_value(place::place(&hosts, class, policy))?;
            crate::set_field(&mut v, "schema", json!(place::DECISION_SCHEMA));
            crate::set_field(&mut v, "class", json!(class.name));
            v
        }
        None => serde_json::to_value(a.classes.iter().map(|c| place::fill(&hosts, c, policy, now)).collect::<Vec<_>>())?,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn parses_hosts_tokens_and_classes() {
        let a = parse(s(&[
            "place", "2x4", "--host", "h1=https://h1.example:7070/", "--host", "h2=http://10.0.0.2:7070@/etc/t",
            "--token-file", "/t", "--class", "4x8", "--min-spare", "2",
        ]))
        .unwrap();
        assert_eq!(a.place_class.unwrap().name, "2x4");
        assert_eq!(a.hosts[0], ("h1".into(), "https://h1.example:7070".into(), None));
        assert_eq!(a.hosts[1], ("h2".into(), "http://10.0.0.2:7070".into(), Some("/etc/t".into())));
        assert_eq!(a.classes.len(), 1);
        assert_eq!(a.min_spare, 2);
        let f = parse(s(&["fill", "--capacity-file", "x.json"])).unwrap();
        assert_eq!(f.classes, Class::defaults());
        assert!(parse(s(&["fill"])).is_err());
        assert!(parse(s(&["place", "big", "--capacity-file", "x"])).is_err());
        assert!(parse(s(&["grow"])).is_err());
    }

    #[test]
    fn capacities_read_one_or_many_and_check_the_schema() {
        let one = serde_json::to_string(&unread("a")).unwrap();
        assert_eq!(parse_capacities(&one).unwrap().len(), 1);
        assert_eq!(parse_capacities(&format!("[{one},{one}]")).unwrap().len(), 2);
        let wrong = one.replace("vmd-capacity/v1", "vmd-capacity/v9");
        assert!(parse_capacities(&wrong).is_err());
    }

    #[test]
    fn old_records_stop_accepting() {
        let mut h = unread("a");
        h.accepting = true;
        h.at_unix_ms = 1_000;
        let mut fresh = h.clone();
        fresh.host = "b".into();
        fresh.at_unix_ms = 100_000;
        let mut v = vec![h, fresh];
        age_out(&mut v, 130_000, 120);
        assert!(!v[0].accepting);
        assert!(v[1].accepting);
    }
}
