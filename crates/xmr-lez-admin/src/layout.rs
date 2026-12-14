//! The file layout of design 7.1 and its roots.
//!
//! - Kinds `stagenet` and `dev` live under `alpha/run/lez` (no `--root`).
//! - Kind `throwaway` lives under a `--root` that must lie in a temporary
//!   folder (`$TMPDIR`, `/private/tmp` or `/private/var/folders`), never under
//!   `alpha/run/lez`, so a test run never mixes with a real deployment.
//! - Kind `app-dev` (spec/APP-v1-alpha.md 9 (a)) lives under a `--root` that
//!   must be absolute and never under `alpha/run` (the app passes
//!   `<data>/dev/lez`; tests pass a temporary folder). On disk it is kind
//!   `dev` with `"app_dev": true` in `deployment.json` ([`APP_DEV_MARKER`]),
//!   because `DeploymentKind` belongs to `xmr-lez-client`.
//! - Kind `app-stagenet` (phase G design 1.2, 2.3, D3) is the install's own
//!   stagenet LEZ chain: an absolute `--root` as app-dev's (the app passes
//!   `<data>/stagenet/lez`), ports outside 18800-18899, policy `stage-a`
//!   only, immutable deploys (as every v2 deploy). On disk it is kind
//!   `stagenet` with `"app_stagenet": true` ([`APP_STAGENET_MARKER`]).
//!
//! The registered-sets ledger is `alpha/run/lez/registered-sets.jsonl` for
//! `stagenet` and `dev`, `<root>/registered-sets.jsonl` for `app-dev` and
//! `app-stagenet`, and none for `throwaway`.

use std::path::{Path, PathBuf};

use xmr_lez_client::files::{Deployment, DeploymentKind};

use crate::Fail;

pub const LEDGER_FILE: &str = "registered-sets.jsonl";

/// `deployment.json`'s field that marks a `dev` deployment as kind `app-dev`.
pub const APP_DEV_MARKER: &str = "app_dev";

/// `deployment.json`'s field that marks a `stagenet` deployment as kind
/// `app-stagenet` (phase G design 2.3).
pub const APP_STAGENET_MARKER: &str = "app_stagenet";

/// The admin tool's kinds: the stored [`DeploymentKind`]s plus `app-dev`,
/// stored as `dev` with [`APP_DEV_MARKER`], and `app-stagenet`, stored as
/// `stagenet` with [`APP_STAGENET_MARKER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stagenet,
    Dev,
    AppDev,
    AppStagenet,
    Throwaway,
}

impl Kind {
    pub fn parse(s: &str) -> Result<Kind, Fail> {
        match s {
            "stagenet" => Ok(Kind::Stagenet),
            "dev" => Ok(Kind::Dev),
            "app-dev" => Ok(Kind::AppDev),
            "app-stagenet" => Ok(Kind::AppStagenet),
            "throwaway" => Ok(Kind::Throwaway),
            other => Err(Fail::usage(format!("--kind {other:?}: stagenet, dev, app-dev, app-stagenet or throwaway"))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Stagenet => "stagenet",
            Kind::Dev => "dev",
            Kind::AppDev => "app-dev",
            Kind::AppStagenet => "app-stagenet",
            Kind::Throwaway => "throwaway",
        }
    }

    /// The kind written to `deployment.json` (`app-dev` is stored as `dev`,
    /// `app-stagenet` as `stagenet`).
    pub fn stored(self) -> DeploymentKind {
        match self {
            Kind::Stagenet | Kind::AppStagenet => DeploymentKind::Stagenet,
            Kind::Dev | Kind::AppDev => DeploymentKind::Dev,
            Kind::Throwaway => DeploymentKind::Throwaway,
        }
    }

    /// The marker `init` writes as `true` into `deployment.json`, if any.
    pub fn marker(self) -> Option<&'static str> {
        match self {
            Kind::AppDev => Some(APP_DEV_MARKER),
            Kind::AppStagenet => Some(APP_STAGENET_MARKER),
            Kind::Stagenet | Kind::Dev | Kind::Throwaway => None,
        }
    }

    /// The app's own chains (app-dev, app-stagenet): a custom root, the
    /// ledger at the root, ports outside 18800-18899, and a standalone home
    /// set up with `app_dev` (the port rule; L01).
    pub fn is_app(self) -> bool {
        matches!(self, Kind::AppDev | Kind::AppStagenet)
    }

    /// The kind of a loaded deployment. Each marker is valid only on its
    /// own stored kind (`app_dev` on `dev`, `app_stagenet` on `stagenet`),
    /// only as `true`, and never both; anything else is refused.
    pub fn of(d: &Deployment) -> Result<Kind, Fail> {
        let bad = |m: &str, v: &serde_json::Value, on: &str| {
            Err(Fail::Error(format!("deployment.json: {m} {v} on kind {:?}: only a {on} deployment carries it, as true", d.kind)))
        };
        match (d.kind, d.extra.get(APP_DEV_MARKER), d.extra.get(APP_STAGENET_MARKER)) {
            (DeploymentKind::Dev, Some(serde_json::Value::Bool(true)), None) => Ok(Kind::AppDev),
            (DeploymentKind::Stagenet, None, Some(serde_json::Value::Bool(true))) => Ok(Kind::AppStagenet),
            (k, None, None) => Ok(Kind::from(k)),
            (_, Some(v), _) => bad(APP_DEV_MARKER, v, "dev"),
            (_, None, Some(v)) => bad(APP_STAGENET_MARKER, v, "stagenet"),
        }
    }

    /// Kinds whose registrations are written to a ledger (all but throwaway).
    pub fn is_real(self) -> bool {
        self != Kind::Throwaway
    }
}

impl From<DeploymentKind> for Kind {
    fn from(k: DeploymentKind) -> Kind {
        match k {
            DeploymentKind::Stagenet => Kind::Stagenet,
            DeploymentKind::Dev => Kind::Dev,
            DeploymentKind::Throwaway => Kind::Throwaway,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Layout {
    /// The `alpha/` folder (only for stagenet and dev, which live in
    /// `alpha/run/lez` with its ledger; the test keys are compiled in,
    /// design 2.3). The empty path when none was given ([`has_alpha`]).
    pub alpha: PathBuf,
    /// `alpha/run/lez`, or the `--root` of a throwaway, app-dev or
    /// app-stagenet deployment.
    pub root: PathBuf,
    /// `--root` was given (throwaway, app-dev and app-stagenet only).
    pub custom_root: bool,
    /// The root lies inside a temporary folder (always so for throwaway).
    pub root_in_temp: bool,
    pub name: String,
}

/// The `alpha/` folder: `--alpha`, else `$XMR_ALPHA_DIR`, else none (an
/// empty path, see [`has_alpha`]).
///
/// The tool never falls back to the tree it was built from: that path
/// would be compiled into the binary, so two builds from two roots would
/// differ and the build folder would ship to users (N01 O3, RC1). Without
/// an alpha folder, the kinds with a `--root` (app-dev, app-stagenet,
/// throwaway) work as before; stagenet and dev, which live in
/// `alpha/run/lez`, are refused by [`Layout::new`]. The unit tests alone
/// fall back to the repository.
pub fn alpha_dir(flag: Option<&str>) -> PathBuf {
    let p = flag
        .filter(|f| !f.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XMR_ALPHA_DIR").filter(|v| !v.is_empty()).map(PathBuf::from))
        .unwrap_or_else(default_alpha);
    if !has_alpha(&p) {
        return p;
    }
    p.canonicalize().unwrap_or(p)
}

/// No alpha folder was given: the empty path.
#[cfg(not(test))]
fn default_alpha() -> PathBuf {
    PathBuf::new()
}

/// The unit tests' alpha folder: the repository (test binaries only).
#[cfg(test)]
fn default_alpha() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Whether `alpha` names an alpha folder (not the empty path of
/// [`alpha_dir`] without `--alpha` or `$XMR_ALPHA_DIR`).
pub fn has_alpha(alpha: &Path) -> bool {
    !alpha.as_os_str().is_empty()
}

/// `[a-z0-9][a-z0-9_-]{0,47}`, and not a name the layout uses itself.
pub fn check_name(name: &str) -> Result<(), Fail> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name.bytes().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        && !matches!(name, "secrets" | "bin" | "evidence");
    if ok {
        Ok(())
    } else {
        Err(Fail::usage(format!("--deployment {name:?}: expected [a-z0-9][a-z0-9_-]{{0,47}}, not secrets, bin or evidence")))
    }
}

/// The temporary folders a throwaway root may lie in. `$TMPDIR` differs
/// inside and outside Claude Code's sandbox (`/private/tmp/…` and
/// `/private/var/folders/…`), so both are accepted. On Linux `/tmp` is no
/// link into `/private`: it is listed itself, or a root under it is refused
/// whenever `TMPDIR` is another folder (CI2 F2: e2e's data under `/tmp`,
/// its `TMPDIR` its own). The pilot takes the same folders (APP 3).
pub fn temp_roots() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(t) = std::env::temp_dir().canonicalize() {
        v.push(t);
    }
    v.push(PathBuf::from("/tmp"));
    v.push(PathBuf::from("/private/tmp"));
    v.push(PathBuf::from("/private/var/folders"));
    v
}

/// `path` (canonical) lies strictly inside a temporary folder.
pub fn is_under_temp(path: &Path) -> bool {
    temp_roots().iter().any(|t| path.starts_with(t) && path != t.as_path())
}

/// A `--root` written under a temporary folder: [`Layout::new`] creates such
/// a root (0700) before it checks the canonical form.
fn written_under_temp(r: &str) -> bool {
    ["/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"].iter().any(|t| r.starts_with(t))
        || std::env::temp_dir().to_str().is_some_and(|t| r.starts_with(t))
}

impl Layout {
    /// `root`: the `--root` flag. Without it the root is `alpha/run/lez`.
    /// With it the root must be absolute, and never under `alpha/run` nor
    /// an ancestor of it.
    ///
    /// - A root written under a temporary folder is created (0700) so that
    ///   its canonical form can be checked, and must resolve inside one
    ///   (throwaway, and app-dev in tests).
    /// - Any other root (app-dev: `<data>/dev/lez`) is not created here:
    ///   it must exist, or its parent must, and is checked in canonical form
    ///   (`init` creates it). [`Layout::check_kind`] then allows such a root
    ///   only for app-dev.
    pub fn new(alpha: PathBuf, root: Option<&str>, name: &str) -> Result<Layout, Fail> {
        check_name(name)?;
        let (root, custom_root, root_in_temp) = match root {
            // N01 O3: without an alpha folder there is no alpha/run/lez, and
            // never a path relative to the working folder.
            None if !has_alpha(&alpha) => {
                return Err(Fail::usage(
                    "no --root and no alpha folder: stagenet and dev deployments live in <alpha>/run/lez, so pass --alpha DIR \
                     or set XMR_ALPHA_DIR; app-dev, app-stagenet and throwaway deployments take --root",
                ))
            }
            None => (alpha.join("run").join("lez"), false, false),
            Some(r) => {
                let p = PathBuf::from(r);
                if !p.is_absolute() {
                    return Err(Fail::usage(format!("--root {r}: must be an absolute path")));
                }
                if p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                    return Err(Fail::usage(format!("--root {r}: must not contain ..")));
                }
                let canon = if written_under_temp(r) {
                    // fix-pilot (review-tools L2): nothing is created or
                    // chmod-ed before the checks. A root that is itself a
                    // symbolic link is refused, and the canonical form of its
                    // nearest existing ancestor (plus the rest) must already
                    // be under a temporary folder and outside alpha/run.
                    if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                        return Err(Fail::usage(format!("--root {r}: must not be a symbolic link")));
                    }
                    let before = nearest_existing_canonical(&p).map_err(|why| Fail::usage(format!("--root {r}: {why}")))?;
                    if !is_under_temp(&before) {
                        return Err(Fail::usage(format!("--root {r}: resolves to {}, not under $TMPDIR", before.display())));
                    }
                    check_outside_run(&alpha, &before)?;
                    xmr_lez_client::modes::create_private_dir(&p).map_err(|e| Fail::Error(format!("{r}: {e}")))?;
                    let canon = p.canonicalize().map_err(|e| Fail::Error(format!("{r}: {e}")))?;
                    if !is_under_temp(&canon) {
                        return Err(Fail::usage(format!("--root {r}: resolves to {}, not under $TMPDIR", canon.display())));
                    }
                    canon
                } else {
                    resolve_without_creating(&p).map_err(|why| Fail::usage(format!("--root {r}: {why}")))?
                };
                check_outside_run(&alpha, &canon)?;
                let in_temp = is_under_temp(&canon);
                // fix-pilot (review-tools L7): an app-dev root outside the
                // temporary folders is `<data>/dev/lez`, never inside alpha
                // (the source tree; build.sh copies lez/programs). Without an
                // alpha folder there is nothing to be inside.
                if !in_temp && has_alpha(&alpha) {
                    let alpha_canon = alpha.canonicalize().unwrap_or_else(|_| alpha.clone());
                    if canon.starts_with(&alpha_canon) {
                        return Err(Fail::usage(format!("--root {r}: must not lie inside the alpha folder")));
                    }
                }
                (canon, true, in_temp)
            }
        };
        Ok(Layout { alpha, root, custom_root, root_in_temp, name: name.to_owned() })
    }

    pub fn dep_dir(&self) -> PathBuf {
        self.root.join(&self.name)
    }
    pub fn secrets(&self) -> PathBuf {
        self.root.join("secrets").join(&self.name)
    }
    pub fn sequencer_home(&self) -> PathBuf {
        self.secrets().join("sequencer")
    }
    pub fn admin_wallet(&self) -> PathBuf {
        self.secrets().join("admin-wallet")
    }
    pub fn relayer_wallet(&self) -> PathBuf {
        self.secrets().join("relayer-wallet")
    }
    pub fn first_run_file(&self, wallet: &str) -> PathBuf {
        self.secrets().join(format!("{wallet}.first-run.txt"))
    }
    /// The alpha ledger of stagenet and dev, `alpha/run/lez/registered-sets.jsonl`.
    pub fn ledger(&self) -> PathBuf {
        self.alpha.join("run").join("lez").join(LEDGER_FILE)
    }
    /// The ledger `register-set` uses for `kind`: app-dev and app-stagenet
    /// keep their own at `<root>/registered-sets.jsonl` (spec/APP-v1-alpha.md
    /// 9 (a), design 2.3); the others use the alpha ledger (throwaway never
    /// writes it).
    pub fn ledger_of(&self, kind: Kind) -> PathBuf {
        if kind.is_app() {
            self.root.join(LEDGER_FILE)
        } else {
            self.ledger()
        }
    }
    pub fn programs_dir(&self) -> PathBuf {
        self.dep_dir().join("programs")
    }
    pub fn evidence_dir(&self) -> PathBuf {
        self.dep_dir().join("evidence")
    }

    /// A throwaway deployment only under `--root`; stagenet and dev never.
    /// (The stored kind; `dev` here is kind `dev`, never app-dev.)
    pub fn check_kind(&self, kind: DeploymentKind) -> Result<(), Fail> {
        self.check_admin_kind(Kind::from(kind))
    }

    /// The root rule of each kind: stagenet and dev in `alpha/run/lez`,
    /// throwaway under a `--root` inside a temporary folder, app-dev and
    /// app-stagenet under any `--root` that [`Layout::new`] accepted.
    pub fn check_admin_kind(&self, kind: Kind) -> Result<(), Fail> {
        match (kind, self.custom_root) {
            (Kind::Throwaway, true) if !self.root_in_temp => {
                Err(Fail::usage("a throwaway deployment needs --root under $TMPDIR (never alpha/run/lez)"))
            }
            (Kind::Throwaway | Kind::AppDev | Kind::AppStagenet, true) | (Kind::Stagenet | Kind::Dev, false) => Ok(()),
            (Kind::Throwaway, false) => {
                Err(Fail::usage("a throwaway deployment needs --root under $TMPDIR (never alpha/run/lez)"))
            }
            (Kind::AppDev, false) => Err(Fail::usage(
                "an app-dev deployment needs --root: an absolute folder outside alpha/run (the app's <data>/dev/lez)",
            )),
            (Kind::AppStagenet, false) => Err(Fail::usage(
                "an app-stagenet deployment needs --root: an absolute folder outside alpha/run (the app's <data>/stagenet/lez)",
            )),
            (_, true) => Err(Fail::usage(
                "--root is for throwaway and app-dev or app-stagenet deployments only; stagenet and dev live in alpha/run/lez",
            )),
        }
    }

    /// [`Layout::check_admin_kind`] for a loaded deployment, plus (fix-pilot,
    /// review-tools M1) what `init` checked, on every command and for every
    /// kind: the port fits the kind, the policy fits the kind, and the
    /// sequencer home and both wallet homes are this layout's own. So a
    /// changed `deployment.json` cannot point an app-dev root at the
    /// stagenet sequencer or wallets.
    pub fn check_deployment(&self, d: &Deployment) -> Result<Kind, Fail> {
        let kind = Kind::of(d)?;
        self.check_admin_kind(kind)?;
        check_kind_port(kind, d.port).map_err(|e| Fail::Error(format!("deployment.json's port does not fit its kind: {}", e.text())))?;
        crate::setup::check_policy(kind, &d.policy)
            .map_err(|e| Fail::Error(format!("deployment.json's policy does not fit its kind: {}", e.text())))?;
        let same = |recorded: &str, own: &Path| {
            let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            canon(Path::new(recorded)) == canon(own)
        };
        if !same(&d.sequencer_home, &self.sequencer_home()) {
            return Err(Fail::Error("deployment.json's sequencer home is not this deployment's own (secrets/<name>/sequencer)".into()));
        }
        for (what, home, own) in [
            ("admin", d.admin.wallet_home.as_deref(), self.admin_wallet()),
            ("relayer", d.relayer.wallet_home.as_deref(), self.relayer_wallet()),
        ] {
            if home.is_some_and(|h| !same(h, &own)) {
                return Err(Fail::Error(format!("deployment.json's {what} wallet home is not this deployment's own (secrets/<name>/{what}-wallet)")));
            }
        }
        Ok(kind)
    }
}

/// The canonical form of the nearest existing ancestor of `p`, joined with
/// the rest of `p` (which does not exist yet). `p` has no `..` part.
fn nearest_existing_canonical(p: &Path) -> Result<PathBuf, String> {
    let mut base = p.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    while std::fs::symlink_metadata(&base).is_err() {
        let (Some(parent), Some(name)) = (base.parent(), base.file_name()) else {
            return Err("has no existing ancestor".into());
        };
        rest.push(name.to_owned());
        base = parent.to_path_buf();
    }
    let mut c = base.canonicalize().map_err(|e| e.to_string())?;
    for n in rest.iter().rev() {
        c.push(n);
    }
    Ok(c)
}

/// The canonical form of `p` without creating anything: `p` itself if it
/// exists, else its existing parent's canonical form joined with its name.
fn resolve_without_creating(p: &Path) -> Result<PathBuf, String> {
    if p.exists() {
        let c = p.canonicalize().map_err(|e| e.to_string())?;
        if !c.is_dir() {
            return Err("not a folder".into());
        }
        return Ok(c);
    }
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err("has no parent folder".into());
    };
    if !parent.is_dir() {
        return Err(format!("neither it nor its parent {} exists", parent.display()));
    }
    let c = parent.canonicalize().map_err(|e| e.to_string())?;
    Ok(c.join(name))
}

/// A custom root never lies under `alpha/run` (where the real deployments
/// and the alpha ledger live), and never contains it.
fn check_outside_run(alpha: &Path, canon: &Path) -> Result<(), Fail> {
    // No alpha folder: no alpha/run to stay out of (and never a relative
    // `run` resolved against the working folder).
    if !has_alpha(alpha) {
        return Ok(());
    }
    let run = alpha.join("run");
    let mut runs = vec![run.clone()];
    if let Ok(c) = run.canonicalize() {
        runs.push(c);
    }
    for run in &runs {
        if canon.starts_with(run) {
            return Err(Fail::usage("--root must not lie under alpha/run".to_string()));
        }
        if run.starts_with(canon) {
            return Err(Fail::usage(format!("--root {}: contains alpha/run; use a folder of its own", canon.display())));
        }
    }
    Ok(())
}

/// The ports a kind may use (design 8.3): stagenet and dev outside the test
/// range, throwaway inside 18850-18869 (P and P+1).
pub fn check_port(kind: DeploymentKind, port: u16) -> Result<(), Fail> {
    let p = u32::from(port);
    if !(18800..=18898).contains(&p) {
        return Err(Fail::usage("--port: P and P+1 must lie in 18800-18899"));
    }
    let in_test_range = (18850..=18868).contains(&p);
    match kind {
        DeploymentKind::Throwaway if !in_test_range => Err(Fail::usage("--port: a throwaway deployment uses 18850-18868 (P+1 ≤ 18869)")),
        DeploymentKind::Stagenet | DeploymentKind::Dev if (18849..=18869).contains(&p) => {
            Err(Fail::usage("--port: 18850-18869 are kept for test runs"))
        }
        _ => Ok(()),
    }
}

/// The ports of kinds `app-dev` and `app-stagenet` (spec/APP-v1-alpha.md
/// 9 (a), review F16, design 2.3): P and P+1 only outside 18800-18899, with
/// 18840-18849 refused by name (kept for the real LEZ deployments), P ≥ 1024
/// and P+1 ≤ 65535. The same rule as `lez_standalone.py`
/// `check_app_dev_ports` (T01) and `xmr_lez_standalone::home`.
#[cfg(test)]
pub fn check_app_dev_port(port: u16) -> Result<(), Fail> {
    check_app_port(Kind::AppDev, port)
}

/// [`check_app_dev_port`], naming `kind` in the refusal.
pub fn check_app_port(kind: Kind, port: u16) -> Result<(), Fail> {
    let p = u32::from(port);
    let k = kind.name();
    for q in [p, p + 1] {
        if (18840..=18849).contains(&q) {
            return Err(Fail::usage(format!(
                "--port {port}: port {q} is in 18840-18849, kept for the real LEZ deployments (run/lez); an {k} deployment never uses them"
            )));
        }
    }
    for q in [p, p + 1] {
        if (18800..=18899).contains(&q) {
            return Err(Fail::usage(format!(
                "--port {port}: an {k} deployment's P and P+1 must both lie outside 18800-18899 (the LEZ tools' range)"
            )));
        }
    }
    if p < 1024 || p + 1 > 65535 {
        return Err(Fail::usage(format!("--port {port}: P must be at least 1024 and P+1 at most 65535")));
    }
    Ok(())
}

/// [`check_port`] by the admin tool's kind.
pub fn check_kind_port(kind: Kind, port: u16) -> Result<(), Fail> {
    match kind {
        Kind::AppDev | Kind::AppStagenet => check_app_port(kind, port),
        Kind::Stagenet | Kind::Dev | Kind::Throwaway => check_port(kind.stored(), port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VC-1, VR1-2: some tests need roots outside the temporary folders and
    /// take them from the checkout (`CARGO_MANIFEST_DIR`, or the alpha
    /// folder's parent). In a checkout under a temporary folder those are
    /// temporary roots, which `Layout::new` creates (0700) and accepts, so
    /// the checks would fail and leave folders in the tree. Then this gives
    /// the reason, and the test skips those checks before any `Layout::new`
    /// on them; `None` when every root lies outside the temporary folders,
    /// as written and in canonical form.
    fn temp_checkout(roots: &[&Path]) -> Option<String> {
        roots.iter().find_map(|p| {
            let written = p.to_str().is_none_or(written_under_temp);
            let canon = nearest_existing_canonical(p).ok();
            let resolved = canon.as_deref().is_none_or(is_under_temp);
            (written || resolved).then(|| match canon {
                Some(c) => format!("{} (resolves to {}) lies in a temporary folder, so it cannot stand for a root outside them", p.display(), c.display()),
                None => format!("{} cannot be resolved, so it cannot stand for a root outside the temporary folders", p.display()),
            })
        })
    }

    /// CI2 F2: a root under `/tmp` is temporary whatever `TMPDIR` says (on
    /// Linux `/tmp` is canonical; on macOS no canonical path starts with it).
    #[test]
    fn a_root_under_tmp_is_temporary_whatever_tmpdir_says() {
        assert!(is_under_temp(Path::new("/tmp/xmr-e2e-data.Ab12Cd/dev/lez")));
        assert!(!is_under_temp(Path::new("/tmp")), "strictly inside");
        assert!(!is_under_temp(Path::new("/tmpx/dev/lez")), "a whole component");
    }

    /// VC-1, VR1-2: the skip above fires for a root in a temporary folder,
    /// and not for one under `$HOME` or `/`.
    #[test]
    fn a_temporary_checkout_is_named_before_its_roots_are_used() {
        let tmp = std::env::temp_dir().join(format!("xmr-admin-tempcheckout-{}", std::process::id()));
        let named = temp_checkout(&[&tmp.join("crates").join("no-such-root")]).expect("a root written under $TMPDIR");
        assert!(named.contains("temporary folder"), "{named}");
        assert!(temp_checkout(&[Path::new("/private/tmp/x/no-such-root")]).is_some());
        assert!(temp_checkout(&[Path::new("/no-such-top-x"), Path::new("/var/folders/x")]).is_some(), "any of the roots");
        assert!(!tmp.exists(), "nothing created");
        let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| !is_under_temp(&h.canonicalize().unwrap_or_default()));
        if let Some(home) = home {
            assert!(temp_checkout(&[&home.join("no-such-root-x")]).is_none(), "a root under $HOME is outside");
        }
        assert!(temp_checkout(&[Path::new("/no-such-top-x")]).is_none(), "a root under / is outside");
    }

    #[test]
    fn names_ports_and_roots() {
        assert!(check_name("stagenet").is_ok());
        assert!(check_name("it-1_a").is_ok());
        for bad in ["", "Stagenet", "-x", "a/b", "secrets", "bin", "evidence", "../x", &"a".repeat(49)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert!(check_port(DeploymentKind::Throwaway, 18856).is_ok());
        assert!(check_port(DeploymentKind::Throwaway, 18840).is_err());
        assert!(check_port(DeploymentKind::Throwaway, 18869).is_err());
        assert!(check_port(DeploymentKind::Stagenet, 18840).is_ok());
        assert!(check_port(DeploymentKind::Dev, 18844).is_ok());
        assert!(check_port(DeploymentKind::Stagenet, 18856).is_err());
        assert!(check_port(DeploymentKind::Stagenet, 18899).is_err());

        let alpha = alpha_dir(None);
        let l = Layout::new(alpha.clone(), None, "stagenet").unwrap();
        assert_eq!(l.dep_dir(), alpha.join("run/lez/stagenet"));
        assert_eq!(l.secrets(), alpha.join("run/lez/secrets/stagenet"));
        assert!(l.check_kind(DeploymentKind::Stagenet).is_ok());
        assert!(l.check_kind(DeploymentKind::Throwaway).is_err());
        assert!(Layout::new(alpha.clone(), Some("relative/x"), "t").is_err());
        assert!(Layout::new(alpha.clone(), Some("/Users/x/y"), "t").is_err());
        let tmp = std::env::temp_dir().join(format!("xmr-admin-layout-{}", std::process::id()));
        let l = Layout::new(alpha.clone(), Some(tmp.to_str().unwrap()), "t").unwrap();
        assert!(l.custom_root);
        assert!(l.check_kind(DeploymentKind::Throwaway).is_ok());
        assert!(l.check_kind(DeploymentKind::Dev).is_err());
        assert_eq!(l.ledger(), alpha.join("run/lez/registered-sets.jsonl"));
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    fn usage_text(r: Result<(), Fail>) -> String {
        match r {
            Err(Fail::Usage(why)) => why,
            other => panic!("expected a usage refusal, got {other:?}"),
        }
    }

    /// spec/APP-v1-alpha.md 9 (a), review F16: app-dev's ports.
    #[test]
    fn app_dev_ports_only_outside_18800_18899_and_18840_18849_by_name() {
        for ok in [18740, 19140, 18798, 18900, 1024, 65534] {
            assert!(check_app_dev_port(ok).is_ok(), "{ok}");
            assert!(check_kind_port(Kind::AppDev, ok).is_ok(), "{ok}");
        }
        // 18839 (ops 18840) to 18849: named as the real deployments' ports.
        for named in [18839, 18840, 18841, 18844, 18848, 18849] {
            let why = usage_text(check_app_dev_port(named));
            assert!(why.contains("18840-18849") && why.contains("kept for the real LEZ deployments"), "{named}: {why}");
        }
        // The rest of 18800-18899 (P or P+1 inside), by the range rule.
        for range in [18799, 18800, 18820, 18838, 18850, 18856, 18898, 18899] {
            let why = usage_text(check_app_dev_port(range));
            assert!(why.contains("outside 18800-18899") && !why.contains("kept for"), "{range}: {why}");
        }
        for bad in [1, 1023, 65535] {
            assert!(check_app_dev_port(bad).is_err(), "{bad}");
        }
        // The other kinds keep their rules.
        assert!(check_kind_port(Kind::Stagenet, 18840).is_ok());
        assert!(check_kind_port(Kind::Dev, 18844).is_ok());
        assert!(check_kind_port(Kind::Throwaway, 18856).is_ok());
        assert!(check_kind_port(Kind::Stagenet, 19140).is_err());
        assert!(check_kind_port(Kind::AppDev, 18840).is_err());
    }

    fn deployment(kind: &str, marker: Option<serde_json::Value>) -> Deployment {
        let mut v = serde_json::json!({
            "format": xmr_lez_client::files::DEPLOYMENT_FORMAT, "name": "dev", "kind": kind, "port": 19140,
            "policy": "development", "app_id": "xmr-attestation-pilot-alpha", "lez_commit": "x",
            "block_interval": "2s", "sequencer_home": "/tmp/x/sequencer", "bin_dir": "/tmp/x/bin",
            "admin": {"account_id": "a", "initial_key": "k"}, "relayer": {"account_id": "r", "initial_key": "k"},
        });
        if let Some(m) = marker {
            v[APP_DEV_MARKER] = m;
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn app_dev_kind_names_and_marker() {
        for (s, k) in [("stagenet", Kind::Stagenet), ("dev", Kind::Dev), ("app-dev", Kind::AppDev), ("app-stagenet", Kind::AppStagenet), ("throwaway", Kind::Throwaway)] {
            assert_eq!(Kind::parse(s).ok(), Some(k));
            assert_eq!(k.name(), s);
        }
        assert!(Kind::parse("app_dev").is_err() && Kind::parse("appdev").is_err());
        assert_eq!(Kind::AppDev.stored(), DeploymentKind::Dev);
        assert!(Kind::AppDev.is_real() && Kind::Dev.is_real() && !Kind::Throwaway.is_real());
        assert_eq!(Kind::of(&deployment("dev", Some(serde_json::json!(true)))).ok(), Some(Kind::AppDev));
        assert_eq!(Kind::of(&deployment("dev", None)).ok(), Some(Kind::Dev));
        assert_eq!(Kind::of(&deployment("stagenet", None)).ok(), Some(Kind::Stagenet));
        assert_eq!(Kind::of(&deployment("throwaway", None)).ok(), Some(Kind::Throwaway));
        assert!(Kind::of(&deployment("stagenet", Some(serde_json::json!(true)))).is_err());
        assert!(Kind::of(&deployment("throwaway", Some(serde_json::json!(true)))).is_err());
        assert!(Kind::of(&deployment("dev", Some(serde_json::json!(false)))).is_err());
        assert!(Kind::of(&deployment("dev", Some(serde_json::json!("true")))).is_err());
    }

    /// spec/APP-v1-alpha.md 9 (a): an absolute --root, never under run/;
    /// the ledger at <root>/registered-sets.jsonl.
    #[test]
    fn app_dev_roots_and_ledger() {
        let alpha = alpha_dir(None);
        // No --root: refused for app-dev; stagenet and dev as before.
        let fixed = Layout::new(alpha.clone(), None, "dev").unwrap();
        assert!(fixed.check_admin_kind(Kind::AppDev).is_err());
        assert!(fixed.check_admin_kind(Kind::Dev).is_ok());
        assert_eq!(fixed.ledger_of(Kind::Dev), alpha.join("run/lez/registered-sets.jsonl"));
        assert_eq!(fixed.ledger_of(Kind::Stagenet), alpha.join("run/lez/registered-sets.jsonl"));

        // Relative, with "..", under alpha/run, or containing alpha/run: refused
        // (nothing is created: these roots are not temporary).
        for bad in [
            "relative/lez".to_owned(),
            "lez".to_owned(),
            format!("{}/run/lez/app-dev", alpha.display()),
            format!("{}/run/app-dev", alpha.display()),
            format!("{}/run", alpha.display()),
            format!("{}/crates/../run/x", alpha.display()),
            alpha.display().to_string(),
            "/".to_owned(),
            "/Users/no-such-user-x/data/dev/lez".to_owned(),
        ] {
            assert!(Layout::new(alpha.clone(), Some(&bad), "dev").is_err(), "{bad}");
        }
        assert!(!alpha.join("run/lez/app-dev").exists() && !alpha.join("run/app-dev").exists());

        // A temporary root with a space (the tests' form): app-dev and throwaway.
        let tmp = std::env::temp_dir().join(format!("xmr-admin-appdev-{}", std::process::id()));
        let root = tmp.join("app dev").join("lez");
        let l = Layout::new(alpha.clone(), Some(root.to_str().unwrap()), "dev").unwrap();
        assert!(l.custom_root && l.root_in_temp);
        assert_eq!(l.root, root.canonicalize().unwrap(), "the root is kept in canonical form (T01: vouching compares it)");
        assert!(l.check_admin_kind(Kind::AppDev).is_ok() && l.check_admin_kind(Kind::Throwaway).is_ok());
        assert!(l.check_admin_kind(Kind::Dev).is_err() && l.check_admin_kind(Kind::Stagenet).is_err());
        assert_eq!(l.ledger_of(Kind::AppDev), l.root.join(LEDGER_FILE));
        assert_eq!(l.dep_dir(), l.root.join("dev"));
        assert_eq!(l.sequencer_home(), l.root.join("secrets/dev/sequencer"));
        let mut app_dev = deployment("dev", Some(serde_json::json!(true)));
        app_dev.sequencer_home = l.sequencer_home().display().to_string();
        assert!(l.check_deployment(&app_dev).is_ok());
        let mut throwaway = deployment("throwaway", None);
        throwaway.sequencer_home = l.sequencer_home().display().to_string();
        assert!(l.check_deployment(&throwaway).is_err(), "a throwaway port is 18850-18868 (M1)");
        throwaway.port = 18852;
        assert!(l.check_deployment(&throwaway).is_ok());
        std::fs::remove_dir_all(&tmp).unwrap();

        // A root outside the temporary folders (the app's <data>/dev/lez):
        // accepted for app-dev only, and not created by Layout::new.
        // (Next to the alpha folder, not inside it: review-tools L7.)
        let outside = alpha.parent().unwrap().join(format!("no-such-app-dev-root-{}", std::process::id()));
        let inside = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("no-such-app-dev-root-{}", std::process::id()));
        if let Some(why) = temp_checkout(&[&outside, &inside]) {
            eprintln!("app_dev_roots_and_ledger: skipped the roots outside the temporary folders: {why}");
            return;
        }
        assert!(Layout::new(alpha.clone(), Some(inside.to_str().unwrap()), "dev").is_err(), "an app-dev root inside alpha (L7)");
        assert!(!inside.exists());
        let l = Layout::new(alpha.clone(), Some(outside.to_str().unwrap()), "dev").unwrap();
        assert!(!outside.exists(), "Layout::new creates no root outside the temporary folders");
        assert!(l.custom_root && !l.root_in_temp);
        assert!(l.check_admin_kind(Kind::AppDev).is_ok());
        assert!(l.check_admin_kind(Kind::Throwaway).is_err(), "throwaway stays under $TMPDIR");
        assert!(l.check_kind(DeploymentKind::Dev).is_err() && l.check_kind(DeploymentKind::Stagenet).is_err());
        assert_eq!(l.ledger_of(Kind::AppDev), l.root.join("registered-sets.jsonl"));
        assert_ne!(l.ledger_of(Kind::AppDev), l.ledger());
        let mut own = deployment("dev", Some(serde_json::json!(true)));
        own.sequencer_home = l.sequencer_home().display().to_string();
        assert!(l.check_deployment(&own).is_ok());
        assert!(l.check_deployment(&deployment("dev", None)).is_err(), "a plain dev deployment never lives under --root");
        // fix-pilot, review-tools M1: what init checked holds on every
        // command. A changed deployment.json cannot point an app-dev root at
        // a stagenet port, sequencer home, wallet home or policy.
        let stagenet = alpha.join("run/lez/secrets/stagenet");
        let mut bad = own.clone();
        bad.port = 18840;
        assert!(l.check_deployment(&bad).is_err(), "the real deployments' port");
        let mut bad = own.clone();
        bad.sequencer_home = stagenet.join("sequencer").display().to_string();
        assert!(l.check_deployment(&bad).is_err(), "another sequencer home");
        let mut bad = own.clone();
        bad.admin.wallet_home = Some(stagenet.join("admin-wallet").display().to_string());
        assert!(l.check_deployment(&bad).is_err(), "another admin wallet home");
        let mut bad = own.clone();
        bad.relayer.wallet_home = Some(stagenet.join("relayer-wallet").display().to_string());
        assert!(l.check_deployment(&bad).is_err(), "another relayer wallet home");
        let mut bad = own.clone();
        bad.policy = "stage-a".into();
        assert!(l.check_deployment(&bad).is_err(), "a policy that does not fit app-dev");
        let mut good = own.clone();
        good.admin.wallet_home = Some(l.admin_wallet().display().to_string());
        good.relayer.wallet_home = Some(l.relayer_wallet().display().to_string());
        assert!(l.check_deployment(&good).is_ok());
    }

    /// fix-pilot, review-tools L2: a temporary `--root` that is a symbolic
    /// link, or that resolves outside the temporary folders through a linked
    /// ancestor, is refused before anything is created or chmod-ed.
    #[test]
    fn a_linked_temp_root_is_refused_before_anything_changes() {
        use std::os::unix::fs::PermissionsExt;
        let alpha = alpha_dir(None);
        let tmp = std::env::temp_dir().join(format!("xmr-admin-l2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("target")).unwrap();
        std::fs::set_permissions(tmp.join("target"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(tmp.join("target"), tmp.join("root")).unwrap();
        assert!(Layout::new(alpha.clone(), Some(tmp.join("root").to_str().unwrap()), "dev").is_err());
        let mode = std::fs::metadata(tmp.join("target")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the link's target was not chmod-ed");
        // A linked ancestor that leaves the temporary folders: nothing is
        // created at its target.
        let outside = alpha.parent().unwrap().to_path_buf();
        if let Some(why) = temp_checkout(&[&outside]) {
            eprintln!("a_linked_temp_root_is_refused_before_anything_changes: skipped the linked ancestor: {why}");
            std::fs::remove_dir_all(&tmp).unwrap();
            return;
        }
        std::os::unix::fs::symlink(&outside, tmp.join("up")).unwrap();
        let name = format!("no-such-l2-root-{}", std::process::id());
        assert!(Layout::new(alpha.clone(), Some(tmp.join("up").join(&name).to_str().unwrap()), "dev").is_err());
        assert!(!outside.join(&name).exists(), "nothing created outside the temporary folders");
        std::fs::remove_dir_all(&tmp).unwrap();
    }
    /// Design 2.3: kind app-stagenet is stored as stagenet with its marker;
    /// the markers are valid only on their own stored kind, never both.
    #[test]
    fn app_stagenet_kind_names_and_marker() {
        assert_eq!(Kind::parse("app-stagenet").ok(), Some(Kind::AppStagenet));
        assert!(Kind::parse("app_stagenet").is_err() && Kind::parse("appstagenet").is_err());
        assert_eq!(Kind::AppStagenet.stored(), DeploymentKind::Stagenet);
        assert_eq!((Kind::AppStagenet.marker(), Kind::AppDev.marker()), (Some(APP_STAGENET_MARKER), Some(APP_DEV_MARKER)));
        assert!([Kind::Stagenet, Kind::Dev, Kind::Throwaway].iter().all(|k| k.marker().is_none() && !k.is_app()));
        assert!(Kind::AppStagenet.is_app() && Kind::AppDev.is_app() && Kind::AppStagenet.is_real());
        let with = |kind: &str, m: &str, v: serde_json::Value| {
            let mut d = deployment(kind, None);
            d.extra.insert(m.into(), v);
            d
        };
        assert_eq!(Kind::of(&with("stagenet", APP_STAGENET_MARKER, serde_json::json!(true))).ok(), Some(Kind::AppStagenet));
        for (kind, v) in [("dev", serde_json::json!(true)), ("throwaway", serde_json::json!(true)), ("stagenet", serde_json::json!(false)), ("stagenet", serde_json::json!("true")), ("stagenet", serde_json::json!(1))] {
            assert!(Kind::of(&with(kind, APP_STAGENET_MARKER, v.clone())).is_err(), "{kind} {v}");
        }
        // Both markers: refused, whatever the stored kind.
        for kind in ["dev", "stagenet"] {
            let mut d = with(kind, APP_STAGENET_MARKER, serde_json::json!(true));
            d.extra.insert(APP_DEV_MARKER.into(), serde_json::json!(true));
            assert!(Kind::of(&d).is_err(), "{kind} with both markers");
        }
    }

    /// Design 2.3: app-stagenet's ports are app-dev's: outside 18800-18899,
    /// with 18840-18849 refused by name.
    #[test]
    fn app_stagenet_ports_only_outside_18800_18899_and_18840_18849_by_name() {
        for ok in [18790, 19390, 18740, 18900, 1024, 65534] {
            assert!(check_kind_port(Kind::AppStagenet, ok).is_ok(), "{ok}");
        }
        for named in [18839, 18840, 18844, 18849] {
            let why = usage_text(check_kind_port(Kind::AppStagenet, named));
            assert!(why.contains("18840-18849") && why.contains("kept for the real LEZ deployments") && why.contains("app-stagenet"), "{named}: {why}");
        }
        for range in [18799, 18800, 18850, 18856, 18899] {
            let why = usage_text(check_kind_port(Kind::AppStagenet, range));
            assert!(why.contains("outside 18800-18899") && why.contains("app-stagenet") && !why.contains("kept for"), "{range}: {why}");
        }
        for bad in [1, 1023, 65535] {
            assert!(check_kind_port(Kind::AppStagenet, bad).is_err(), "{bad}");
        }
        // The stored kind's own rule does not apply to it (18840 is stagenet's).
        assert!(check_kind_port(Kind::Stagenet, 18840).is_ok() && check_kind_port(Kind::AppStagenet, 18840).is_err());
    }

    /// Design 2.3: a custom root (as app-dev), the ledger at the root, the
    /// policy stage-a only, and the stagenet sequencer and wallets refused.
    #[test]
    fn app_stagenet_roots_ledger_and_policy() {
        let alpha = alpha_dir(None);
        let fixed = Layout::new(alpha.clone(), None, "stagenet").unwrap();
        let why = usage_text(fixed.check_admin_kind(Kind::AppStagenet));
        assert!(why.contains("app-stagenet") && why.contains("--root"), "{why}");
        let tmp = std::env::temp_dir().join(format!("xmr-admin-appstagenet-{}", std::process::id()));
        let l = Layout::new(alpha.clone(), Some(tmp.join("stagenet").join("lez").to_str().unwrap()), "stagenet").unwrap();
        assert!(l.check_admin_kind(Kind::AppStagenet).is_ok());
        assert!(l.check_admin_kind(Kind::Stagenet).is_err(), "plain stagenet never under --root");
        assert_eq!(l.ledger_of(Kind::AppStagenet), l.root.join(LEDGER_FILE));
        assert_ne!(l.ledger_of(Kind::AppStagenet), l.ledger());
        let mut own = deployment("stagenet", None);
        own.extra.insert(APP_STAGENET_MARKER.into(), serde_json::json!(true));
        own.policy = "stage-a".into();
        own.port = 19390;
        own.sequencer_home = l.sequencer_home().display().to_string();
        assert_eq!(l.check_deployment(&own).ok(), Some(Kind::AppStagenet));
        let mut bad = own.clone();
        bad.policy = "development".into();
        assert!(l.check_deployment(&bad).is_err(), "app-stagenet takes only stage-a");
        let mut bad = own.clone();
        bad.port = 18840;
        assert!(l.check_deployment(&bad).is_err(), "the real deployments' port");
        let mut bad = own.clone();
        bad.sequencer_home = alpha.join("run/lez/secrets/stagenet/sequencer").display().to_string();
        assert!(l.check_deployment(&bad).is_err(), "the real stagenet sequencer home");
        let mut plain = own.clone();
        plain.extra.remove(APP_STAGENET_MARKER);
        assert!(l.check_deployment(&plain).is_err(), "a plain stagenet deployment never lives under --root");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// N01 O3: the binary has no compiled-in alpha folder. Without one (the
    /// empty path `alpha_dir` gives outside tests), stagenet and dev are
    /// refused with a usage error, never resolved against the working
    /// folder; the kinds with a --root work, temporary or not.
    #[test]
    fn without_an_alpha_folder_only_the_root_kinds_work() {
        let none = PathBuf::new();
        assert!(!has_alpha(&none) && has_alpha(&alpha_dir(None)), "tests alone fall back to the repository");
        assert_eq!(alpha_dir(Some("/no/such/alpha")), PathBuf::from("/no/such/alpha"));
        for name in ["stagenet", "dev"] {
            let why = match Layout::new(none.clone(), None, name) {
                Err(Fail::Usage(w)) => w,
                other => panic!("{name}: {other:?}"),
            };
            assert!(why.contains("--alpha") && why.contains("XMR_ALPHA_DIR") && why.contains("--root"), "{why}");
        }
        let tmp = std::env::temp_dir().join(format!("xmr-admin-noalpha-{}", std::process::id()));
        let l = Layout::new(none.clone(), Some(tmp.join("stagenet").join("lez").to_str().unwrap()), "stagenet").unwrap();
        assert!(l.root.is_absolute() && l.custom_root && l.root_in_temp);
        for k in [Kind::AppStagenet, Kind::AppDev, Kind::Throwaway] {
            assert!(l.check_admin_kind(k).is_ok(), "{k:?}");
        }
        assert!(l.check_admin_kind(Kind::Stagenet).is_err() && l.check_admin_kind(Kind::Dev).is_err());
        assert_eq!(l.ledger_of(Kind::AppStagenet), l.root.join(LEDGER_FILE));
        // A root outside the temporary folders (the app's <data>/stagenet/lez)
        // is resolved, not created; with no alpha folder nothing contains it.
        let outside = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("no-such-noalpha-root-{}", std::process::id()));
        if let Some(why) = temp_checkout(&[&outside]) {
            eprintln!("without_an_alpha_folder_only_the_root_kinds_work: skipped the root outside the temporary folders: {why}");
            std::fs::remove_dir_all(&tmp).unwrap();
            return;
        }
        let o = Layout::new(none, Some(outside.to_str().unwrap()), "stagenet").unwrap();
        assert!(o.custom_root && !o.root_in_temp && o.check_admin_kind(Kind::AppStagenet).is_ok());
        assert!(!outside.exists(), "nothing created");
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
