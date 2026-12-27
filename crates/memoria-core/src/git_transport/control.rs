//! Staged, fenced synchronization of bare control repositories.
//! This layer checks Git identity, lineage and atomicity. Callers validate the
//! domain's membership, manifest and initial state before any ref changes.
use super::{atomic_push_refs_cas, git_in_dir, validate_ref_name, RefCasOp};
use crate::codec::sha256_hex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::Path,
    time::Duration,
};
mod cache;

/// Ref suffix to full object ID. All entries are direct commit refs.
pub type Refs = BTreeMap<String, String>;

/// Application-specific checks are mandatory, including on a first join.
pub trait ControlPolicy {
    /// True only for a validated empty, untampered initial frontier.
    fn is_empty(&self, root: &Path, frontier: &str) -> Result<bool, String>;
    /// Validate identities and semantic continuity. Joining is possible only
    /// with attested, empty, parentless local roots and no private work.
    fn verify(
        &self,
        root: &Path,
        before: &Refs,
        incoming: &Refs,
        joining: bool,
    ) -> Result<(), String>;
}

const LIVE: &str = "refs/decapod";
const GROUPS: &[&str] = &[
    "meta",
    "frontier",
    "leases",
    "resources",
    "policy",
    "governance",
    "presence",
    "writers",
];
fn conflict(detail: &str) -> String {
    format!("STATE_SYNC_CONFLICT: {detail}")
}

fn refs(root: &Path, prefix: &str) -> Result<Refs, String> {
    let raw = git_in_dir(
        root,
        &[
            "for-each-ref",
            "--format=%(refname)%09%(objectname)%09%(symref)%09%(objecttype)",
            prefix,
        ],
        &[],
    )?;
    let mut out = Refs::new();
    let prefix = format!("{prefix}/");
    for line in std::str::from_utf8(&raw)
        .map_err(|_| conflict("non-UTF-8 control ref"))?
        .lines()
    {
        let mut fields = line.split('\t');
        let suffix = fields
            .next()
            .and_then(|r| r.strip_prefix(&prefix))
            .ok_or_else(|| conflict("unexpected control ref"))?;
        if !GROUPS.contains(&suffix.split('/').next().unwrap_or("")) {
            continue;
        }
        let oid = fields
            .next()
            .ok_or_else(|| conflict("missing ref target"))?;
        if fields.next() != Some("")
            || fields.next() != Some("commit")
            || fields.next().is_some()
            || out.insert(suffix.into(), oid.into()).is_some()
        {
            return Err(conflict("symbolic, non-commit or duplicate control ref"));
        }
    }
    Ok(out)
}

// Pin both locally generated roots. Only this exact untouched pair can
// join a configured remote without an explicit migration or reconciliation.
// Older or damaged repositories do not acquire this proof when reopened.
const INITIAL: &str = "refs/decapod-initial";
const ROOTS: [&str; 2] = ["meta/manifest", "frontier/active"];

/// Attest new roots once, during store creation. Never run during repair or reopen.
pub fn mark_initial(root: &Path) -> Result<(), String> {
    let live = refs(root, LIVE)?;
    let mut script = String::new();
    for name in ROOTS {
        let oid = live
            .get(name)
            .ok_or_else(|| conflict("incomplete initial roots"))?;
        schedule(&mut script, &format!("{LIVE}/{name}"), Some(oid), Some(oid));
        schedule(&mut script, &format!("{INITIAL}/{name}"), None, Some(oid));
    }
    git_in_dir(
        root,
        &["update-ref", "--no-deref", "--stdin"],
        script.as_bytes(),
    )
    .map_err(|_| conflict("cannot attest initial roots"))?;
    Ok(())
}

fn pristine(root: &Path, prior: &Refs, policy: &impl ControlPolicy) -> Result<bool, String> {
    let initial = refs(root, INITIAL)?;
    if initial.len() != 2
        || ROOTS
            .iter()
            .any(|name| initial.get(*name) != prior.get(*name))
        || prior
            .keys()
            .any(|n| !ROOTS.contains(&n.as_str()) && !n.starts_with("presence/"))
    {
        return Ok(false);
    }
    for oid in initial.values() {
        let line = git_in_dir(root, &["rev-list", "--parents", "-n", "1", oid], &[])
            .map_err(|_| conflict("initial history unavailable"))?;
        if line.strip_suffix(b"\n") != Some(oid.as_bytes()) {
            return Ok(false);
        }
    }
    policy.is_empty(root, &initial["frontier/active"])
}

fn seed(root: &Path, remote: &str, prior: &Refs) -> Result<(), String> {
    let ops = ROOTS.map(|key| RefCasOp::Update {
        ref_name: format!("{LIVE}/{key}"),
        new_oid: prior[key].clone(),
        expected_old_oid: None,
    });
    atomic_push_refs_cas(root, remote, &ops)
        .map_err(|_| conflict("bootstrap CAS failed, refresh required"))
}

fn ephemeral(name: &str) -> bool {
    name.starts_with("leases/") || name.starts_with("resources/")
}

fn schedule(script: &mut String, name: &str, old: Option<&String>, new: Option<&String>) {
    match (old, new) {
        (Some(a), Some(b)) if a == b => writeln!(script, "verify {name} {a}"),
        (Some(a), Some(b)) => writeln!(script, "update {name} {b} {a}"),
        (None, Some(b)) => writeln!(script, "create {name} {b}"),
        (Some(a), None) => writeln!(script, "delete {name} {a}"),
        (None, None) => return,
    }
    .expect("format into String");
}

fn promote(
    root: &Path,
    stage: &str,
    observed: &str,
    before: &Refs,
    accepted: &Refs,
    fetched: &Refs,
    policy: &impl ControlPolicy,
) -> Result<(), String> {
    if ROOTS
        .iter()
        .any(|name| !before.contains_key(*name) || !fetched.contains_key(*name))
    {
        return Err(conflict("incomplete control roots"));
    }
    let joining = accepted.is_empty() && pristine(root, before, policy)?;
    if !joining && before["meta/manifest"] != fetched["meta/manifest"] {
        return Err(conflict("incompatible manifest"));
    }
    policy.verify(root, before, fetched, joining)?;
    let mut script = String::from("start\n");
    if joining {
        for name in ROOTS {
            schedule(
                &mut script,
                &format!("{INITIAL}/{name}"),
                before.get(name),
                None,
            );
            schedule(
                &mut script,
                &format!("refs/decapod-bootstrap/{name}"),
                None,
                before.get(name),
            );
        }
    }
    let names: BTreeSet<_> = before
        .keys()
        .chain(fetched.keys())
        .chain(accepted.keys())
        .collect();
    for key in names {
        let old = before.get(key);
        let new = fetched.get(key);
        if old != new && old.is_some() && ephemeral(key) && accepted.get(key) != old {
            return Err(conflict("unconfirmed lease or resource change"));
        }
        if let (Some(a), Some(b)) = (old, new) {
            if a != b && !ephemeral(key) && !(joining && ROOTS.contains(&key.as_str())) {
                git_in_dir(root, &["merge-base", "--is-ancestor", a, b], &[])
                    .map_err(|_| conflict("control ref rewind or divergence"))?;
            }
        }
        let target = if ephemeral(key) { new } else { new.or(old) };
        schedule(&mut script, &format!("{LIVE}/{key}"), old, target);
        if ephemeral(key) || key == "meta/manifest" {
            schedule(
                &mut script,
                &format!("{observed}/{key}"),
                accepted.get(key),
                new,
            );
        }
        if new.is_some() {
            schedule(&mut script, &format!("{stage}/{key}"), new, None);
        }
    }
    script.push_str("prepare\ncommit\n");
    git_in_dir(
        root,
        &["update-ref", "--no-deref", "--stdin"],
        script.as_bytes(),
    )
    .map_err(|_| conflict("local state changed during fetch"))?;
    Ok(())
}

/// Only a read may reuse a recent, independently completed fetch. Use
/// `Read(Duration::ZERO)` to force refresh without permission to seed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Read(Duration),
    Write,
    Writers,
}

/// Distinguish a verified publication from reuse or a never-seeded remote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Refreshed,
    Reused,
    Unseeded,
}

fn endpoint(root: &Path, remote: &str, push: bool) -> Result<Vec<u8>, String> {
    let mut args = vec!["remote", "get-url", "--all"];
    if push {
        args.push("--push");
    }
    args.push(remote);
    let url = git_in_dir(root, &args, &[]).map_err(|_| conflict("remote not configured"))?;
    if url.len() < 2 || !url.ends_with(b"\n") || url[..url.len() - 1].contains(&b'\n') {
        return Err(conflict("expected one remote endpoint"));
    }
    Ok(url)
}

/// Fetch and validate an isolated snapshot. All live, observation and staging
/// refs participate in one expected-old transaction. The host cache is never
/// consulted for a write, an explicit fetch, or a writer-ref refresh.
pub fn synchronize(
    root: &Path,
    remote: &str,
    mode: Mode,
    policy: &impl ControlPolicy,
) -> Result<Outcome, String> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.contains('/')
        || git_in_dir(root, &["rev-parse", "--is-bare-repository"], &[])? != b"true\n"
    {
        return Err(conflict("expected a named remote on a bare repository"));
    }
    validate_ref_name(&format!("refs/remotes/{remote}/decapod"))?;
    let url = endpoint(root, remote, false)?;
    let identity = sha256_hex(&url);
    let observed = format!("refs/decapod-observed/{identity}");
    let gate = cache::Gate::open(root, &identity)?;
    if endpoint(root, remote, false)? != url {
        return Err(conflict("remote changed before fetch"));
    }
    // A create-only seed must be fetched and verified in the same critical
    // section. A second empty snapshot is an error, never another seed.
    for attempt in 0..2 {
        let before = refs(root, LIVE)?;
        let accepted = refs(root, &observed)?;
        if let Mode::Read(age) = mode {
            if gate.fresh(age, &before, &accepted) {
                return Ok(Outcome::Reused);
            }
        }
        gate.invalidate()?;
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| conflict("staging nonce unavailable"))?;
        let stage = format!(
            "refs/remotes/{remote}/decapod/stage-{:032x}",
            u128::from_le_bytes(nonce)
        );
        let specs: Vec<_> = GROUPS
            .iter()
            .filter(|k| **k != "writers" || mode == Mode::Writers)
            .map(|k| format!("{LIVE}/{k}/*:{stage}/{k}/*"))
            .collect();
        let mut args = vec![
            "fetch",
            "--refmap=",
            "--atomic",
            "--no-prune",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-recurse-submodules",
            remote,
        ];
        args.extend(specs.iter().map(String::as_str));
        git_in_dir(root, &args, &[])?;
        let fetched = refs(root, &stage)?;
        let result = (|| {
            if endpoint(root, remote, false)? != url {
                return Err(conflict("remote changed during fetch"));
            }
            if accepted.is_empty() && fetched.is_empty() && mode != Mode::Write {
                return Ok(Outcome::Unseeded);
            }
            if attempt == 0
                && mode == Mode::Write
                && accepted.is_empty()
                && fetched.keys().all(|n| n.starts_with("presence/"))
                && pristine(root, &before, policy)?
            {
                if endpoint(root, remote, true)? != url {
                    return Err(conflict("different bootstrap push endpoint"));
                }
                policy.verify(root, &before, &before, false)?;
                seed(root, remote, &before)?;
                return Ok(Outcome::Unseeded);
            }
            promote(
                root, &stage, &observed, &before, &accepted, &fetched, policy,
            )?;
            // Bind reuse to the exact promoted set, never to a concurrent local tip.
            let mut live = before.clone();
            live.retain(|key, _| !ephemeral(key));
            live.extend(fetched.clone());
            let mut receipt = fetched.clone();
            receipt.retain(|key, _| ephemeral(key) || key == "meta/manifest");
            gate.record(&live, &receipt);
            Ok(Outcome::Refreshed)
        })();
        if result != Ok(Outcome::Refreshed) && !fetched.is_empty() {
            let mut cleanup = String::new();
            for (key, oid) in &fetched {
                schedule(&mut cleanup, &format!("{stage}/{key}"), Some(oid), None);
            }
            git_in_dir(
                root,
                &["update-ref", "--no-deref", "--stdin"],
                cleanup.as_bytes(),
            )
            .map_err(|_| conflict("staged refs require cleanup"))?;
        }
        if mode != Mode::Write || result != Ok(Outcome::Unseeded) {
            return result;
        }
    }
    Err(conflict("bootstrap was not confirmed"))
}
