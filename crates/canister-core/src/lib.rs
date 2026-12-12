//! This module declares canister methods expected by the assets canister client.
mod asset;
mod cert;
mod governance;
mod http;
mod protection;
mod redirect;
mod runtime;
mod state;
mod store;
mod sync;

#[cfg(feature = "canbench-rs")]
mod benches;

use crate::{
    runtime::{CanisterEnv, SystemContext},
    state::State,
    sync::ComputationStatus,
};
use candid::Principal;
use ic_cdk::api::{certified_data_set, data_certificate, msg_caller, time, trap};
use std::cell::RefCell;
use wire_types::SessionId;

pub use governance::ProposedState;
pub use http::{HttpRequest, HttpResponse};
pub use protection::{IssueTokenArgs, ProtectionStatus, TokenInfo};
pub use serde_bytes::ByteBuf;
pub use wire_types::{
    AssetDetails, CanisterConfig, ChunkId, ConfigUpdateError, ConfigUpdateResult, ErrorCode,
    ExecuteOperationsArguments, InitArgs, RedirectRule, StartSyncResult, UploadAssetArguments,
    UploadChunksArguments, Version,
};

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// Mutably borrows the state, then sets `certified_data` to the published root
/// before returning — in the same message. Every update path mutates the state
/// through this, never `STATE.with_borrow_mut` directly.
///
/// The published snapshot (see [`cert::Certifier`]) is what serving reads, and
/// it can change in any step of a multi-message call (a sync publishes before
/// its hashing phase, a maintenance job on its last step). The certificate a
/// query attaches must name that snapshot's root, so the register is updated in
/// the very message that may have published, before the call can yield. Setting
/// an unchanged root is harmless and cheap.
fn with_state_mut<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with_borrow_mut(|s| {
        let result = f(s);
        certified_data_set(s.root_hash());
        result
    })
}

/// The semver release version this canister was built with. The sync plugin
/// checks this against its own version and refuses to proceed on a mismatch, and
/// the value also encodes state-upgradability between releases. See
/// [`wire_types::VERSION`].
pub fn version() -> Version {
    wire_types::VERSION
}

/// Adds `principal` to the authorized set. Controller-guarded at the endpoint.
pub fn authorize(principal: Principal) {
    with_state_mut(|s| s.authorize(principal))
}

/// Removes `principal` from the authorized set. Controller-guarded at the endpoint.
pub fn deauthorize(principal: Principal) {
    with_state_mut(|s| s.deauthorize(&principal))
}

/// Renders an `authorize` payload for voters — the `validator_method` of the SNS
/// generic function that wraps it.
///
/// A generic nervous system function cannot be registered without a validator
/// (`validator_method_name` empty is a rejected proposal), so `authorize` is only
/// reachable by proposal because this exists. Reports whether the principal is
/// already authorized, so a no-op proposal is visible before the vote rather
/// than after.
pub fn validate_authorize(principal: Principal) -> Result<String, String> {
    let already = STATE.with_borrow(|s| s.is_authorized(&principal));
    Ok(format!(
        "Authorize {principal} to sync assets to this canister.\n\n\
         Currently authorized: {}.\n\n\
         A syncing principal can prepare a state change, but cannot make one \
         live — only the governance approver can commit.",
        if already {
            "yes, this changes nothing"
        } else {
            "no"
        }
    ))
}

/// Renders a `deauthorize` payload for voters. See [`validate_authorize`].
pub fn validate_deauthorize(principal: Principal) -> Result<String, String> {
    let authorized = STATE.with_borrow(|s| s.is_authorized(&principal));
    Ok(format!(
        "Revoke {principal}'s authorization to sync assets to this canister.\n\n\
         Currently authorized: {}.\n\n\
         Canister controllers and the governance approver keep their access \
         either way; this list holds only the extra principals.",
        if authorized {
            "yes"
        } else {
            "no, this changes nothing"
        }
    ))
}

pub fn list_authorized() -> Vec<Principal> {
    STATE.with_borrow(|s| s.list_authorized())
}

pub fn start_sync() -> StartSyncResult {
    let system_context = SystemContext::new();
    let caller = msg_caller();

    with_state_mut(|s| {
        let result = s.start_sync(caller, &system_context);
        // Capture the env once, at sync start, so every asset (re)certified by
        // the operations that follow already carries the current `ic_env`
        // cookie. If it changed, the HTML assets are marked stale; the sync's
        // `execute_operations` re-certifies them and publishes the new cookie
        // along with them. Until then serving keeps the published cookie, so
        // nothing here changes what is served. Env vars aren't expected to
        // change mid-sync; `refresh_env` publishes an env-only change without a
        // sync. Only on a real start (not `Busy`).
        if matches!(result, StartSyncResult::Started { .. }) {
            s.capture_env_at_sync_start(&CanisterEnv::load());
        }
        result
    })
}

pub fn upload_chunks(arg: UploadChunksArguments) -> Vec<ChunkId> {
    let system_context = SystemContext::new();

    with_state_mut(|s| match s.upload_chunks(arg, &system_context) {
        Ok(ids) => ids,
        Err(msg) => trap(&msg),
    })
}

/// Applies a group of sync operations. The call flagged `is_final` finalizes the
/// sync and returns the canonical state hash recomputed over the now-final
/// state; every other call returns `None`. Reporting it here means a client
/// never needs a second `state_hash()` round trip to learn what it just
/// installed — though that value is *canister-reported*, so a third party
/// verifying a deploy still reproduces the hash from source (see
/// `docs/verifying-contents.md`).
pub async fn execute_operations(arg: ExecuteOperationsArguments) -> Option<ByteBuf> {
    let arg_ref = &arg;

    let state_hash = loop_with_message_extension_until_completion(|progress| {
        // Fresh per step: a long call spans many messages, and the steps that
        // touch the sync lock must stamp the current time, not the call's start.
        let system_context = SystemContext::new();
        with_state_mut(|s| s.execute_operations(arg_ref, progress, &system_context))
    })
    .await
    .map_err(|msg| trap(&msg))
    .ok()
    .flatten();

    state_hash.map(|hash| ByteBuf::from(hash.to_vec()))
}

/// Writes a group of assets outside a sync, all in one step, and returns the
/// canonical state hash recomputed over the result.
///
/// Discouraged: the assets are in no project's `dist/`, so the canister's hash
/// no longer reproduces from source, and the next sync deletes them unless the
/// project's `_preserve` names them. It exists for platforms that deploy a fixed
/// bundle and must customize a few files afterwards without a build step.
///
/// All or nothing: every asset is written in this call's first message, so a
/// batch that is invalid, or too large to apply within one message's
/// instruction limit, traps and leaves the canister exactly as it was. See
/// [`State::apply_upload_operations`].
///
/// Internally a sync of just these assets — it takes the sync lock and runs a
/// single final `execute_operations` call — so it certifies, re-certifies
/// redirect rules and recomputes the hash exactly as a deploy does. See
/// [`State::begin_upload_assets`] for when it is refused.
pub async fn upload_assets(assets: Vec<UploadAssetArguments>) -> ByteBuf {
    try_upload_assets(assets, Vec::new())
        .await
        .unwrap_or_else(|refusal| trap(refusal.message()))
}

/// [`upload_assets`], except that an upload refused before anything changed
/// (see [`State::begin_upload_assets`]) is returned as an `Err` instead of
/// trapping. A failure after that still traps: the sync lock is held by then,
/// and only a trap rolls it back.
async fn try_upload_assets(
    assets: Vec<UploadAssetArguments>,
    deletions: Vec<String>,
) -> Result<ByteBuf, state::UploadRefusal> {
    let system_context = SystemContext::new();
    let caller = msg_caller();

    let (call, hashing) = with_state_mut(|s| {
        let call = s.begin_upload_assets(caller, assets, deletions, &system_context)?;
        // As in `start_sync`: capture the env before any asset is certified,
        // so an uploaded HTML asset carries the current `ic_env` cookie.
        s.capture_env_at_sync_start(&CanisterEnv::load());
        let hashing = s
            .apply_upload_operations(&call, &system_context)
            .unwrap_or_else(|msg| trap(&msg));
        // Every asset is written and published; `with_state_mut` sets
        // `certified_data` before the first yield.
        Ok::<_, state::UploadRefusal>((call, hashing))
    })?;

    // Only the state-hash recompute is left, which changes nothing served, so
    // it is safe to spread across messages.
    let call_ref = &call;
    let state_hash = loop_with_message_extension_from(hashing, |progress| {
        with_state_mut(|s| s.execute_operations(call_ref, progress, &system_context))
    })
    .await
    .unwrap_or_else(|msg| trap(&msg))
    .unwrap_or_else(|| trap("upload did not finalize"));

    Ok(ByteBuf::from(state_hash.to_vec()))
}

/// Writes one asset outside a sync: [`upload_assets`] with a single entry.
pub async fn upload_asset(arg: UploadAssetArguments) -> ByteBuf {
    upload_assets(vec![arg]).await
}

/// Reacts to a change in the configuration of the group of canisters this one
/// belongs to, by rewriting the three well-known files it serves about itself:
/// `/.well-known/ii-alternative-origins`, `/.well-known/ii-derivation-origin`
/// and `/.well-known/ic-domains`. See [`State::config_update_write`] for
/// what goes in each.
///
/// The write is an [`upload_assets`] of the files, which also deletes
/// `ii-derivation-origin` when the canister has no derivation origin, so they
/// change together or not at all, and everything an upload implies holds: refused in
/// by-proposal mode and during a sync, in no build, and deleted by the next
/// sync unless `_preserve` names the files.
///
/// A payload this canister cannot act on, or an upload refused before it
/// started, is reported as [`ConfigUpdateResult::Err`] with nothing written,
/// so one caller can send the payload to a whole group and collect the
/// verdicts.
///
/// Named for the event, not the action, because further reactions are expected
/// to be added here.
pub async fn on_config_update(config: Vec<(String, CanisterConfig)>) -> ConfigUpdateResult {
    let write = match State::config_update_write(ic_cdk::api::canister_self(), &config) {
        Ok(write) => write,
        Err(error) => return ConfigUpdateResult::Err(error),
    };
    match try_upload_assets(write.uploads, write.deletions).await {
        Ok(_) => ConfigUpdateResult::Ok,
        Err(refusal) => ConfigUpdateResult::Err(refusal.into()),
    }
}

pub fn get_asset_details(start_after: Option<String>) -> Vec<AssetDetails> {
    STATE.with_borrow(|s| s.get_asset_details(start_after))
}

pub fn get_redirect_rules(start_index: u64) -> Vec<RedirectRule> {
    STATE.with_borrow(|s| s.get_redirect_rules(start_index))
}

/// The cached canonical **state hash**: a SHA-256 over the canister's served-
/// content model (every asset's content_type/headers/encoding hashes + the
/// redirect rules — see the `state-hash` crate). Recomputed at the end of every
/// final sync and returned here verbatim.
///
/// `[0; 32]` means "no verifiable hash": before the first sync, and from the
/// moment a sync starts until it finalizes. An abandoned sync therefore leaves
/// zeros rather than the pre-sync hash, which by then describes content the
/// canister no longer serves.
///
/// The endpoint is public and unguarded; the `canister` crate exposes it as an
/// **update** so the reply is consensus-backed and a verifier can trust it
/// against a hash they computed locally from the source build. Returns the
/// cached value with no recomputation, so there is no cycle-DoS vector.
pub fn state_hash() -> ByteBuf {
    STATE.with_borrow(|s| ByteBuf::from(s.cached_state_hash().to_vec()))
}

/// The compression fingerprint of the client that last prepared every asset (see
/// `asset-prep::canary`), or 32 zero bytes if no client has recorded one.
///
/// A syncing client reads this to decide whether the compressed encodings stored
/// here are the ones its own compressors would produce. If they differ — a
/// dependency bump, a different DEFLATE backend, a different target — it must
/// re-prepare every asset instead of trusting an unchanged uncompressed hash to
/// imply unchanged compressed bytes. The canister assigns the bytes no meaning.
pub fn preparation_canary() -> ByteBuf {
    STATE.with_borrow(|s| ByteBuf::from(s.preparation_canary().to_vec()))
}

pub fn http_request(req: HttpRequest) -> HttpResponse {
    if req.certificate_version != Some(2) {
        trap("Only support V2 certification");
    }
    let certificate = data_certificate().unwrap_or_else(|| trap("no data certificate available"));
    // `time()` is readable in a (non-replicated) query; access protection
    // uses it to reject expired tokens. Unlike `root_key`/`env_var_*` (which
    // trap in a query and are snapshotted on the update path), `time` is fine here.
    let now = time();

    STATE.with_borrow(|s| s.http_request(req, &certificate, now))
}

/// Turns access protection on with `login_page` as the exempt login surface.
/// Controller-guarded at the endpoint. Idempotent at the same page; see
/// [`State::enable_protection`]. Re-certifies every asset and rule, staged
/// across messages; refused while a sync is in progress.
pub async fn enable_protection(login_page: String) {
    let caller = msg_caller();
    let session_id =
        with_state_mut(|s| s.enable_protection(caller, login_page, &SystemContext::new()))
            .unwrap_or_else(|msg| trap(&msg));
    run_maintenance(session_id).await;
}

/// Turns access protection off and drops all tokens. Controller-guarded.
/// Staged like [`enable_protection`].
pub async fn disable_protection() {
    let caller = msg_caller();
    let session_id = with_state_mut(|s| s.disable_protection(caller, &SystemContext::new()))
        .unwrap_or_else(|msg| trap(&msg));
    run_maintenance(session_id).await;
}

/// Drives a maintenance job (see [`State::maintenance_step`]) to completion,
/// yielding between steps when the instruction budget runs low. Its last step
/// publishes the re-certified tree. A trap partway leaves the work marked stale
/// for the next job or sync to finish, and the old tree served meanwhile.
async fn run_maintenance(session_id: SessionId) {
    loop_with_message_extension_until_completion(|()| {
        // Fresh per step: each step touches the lock with the current time, so
        // a long job never looks idle.
        let system_context = SystemContext::new();
        with_state_mut(|s| s.maintenance_step(session_id, &system_context))
    })
    .await
    .unwrap_or_else(|msg| trap(&msg));
}

/// Issues an access token and returns its plaintext value (shown once). With
/// `args.value` set, mints that exact (typeable) passphrase; otherwise a
/// high-entropy random value via `raw_rand`. Controller-guarded. Async because
/// random tokens need the management canister's randomness — a rare, off-the-
/// hot-path update.
pub async fn issue_token(args: IssueTokenArgs) -> String {
    let value = match args.value {
        Some(v) => v,
        None => {
            let random = ic_cdk_management_canister::raw_rand()
                .await
                .unwrap_or_else(|e| trap(format!("raw_rand failed: {e:?}")));
            hex::encode(random)
        }
    };
    let now = time();
    with_state_mut(|s| {
        if let Err(msg) = s.issue_token(value.clone(), args.label, args.ttl_secs, now) {
            trap(&msg);
        }
    });
    value
}

/// Revokes the token with the given label (live on the next request).
/// Controller-guarded.
pub fn revoke_token(label: String) {
    with_state_mut(|s| {
        s.revoke_token(&label);
    })
}

/// Live tokens (label + expiry) for the management UI. Controller-guarded.
pub fn list_tokens() -> Vec<TokenInfo> {
    STATE.with_borrow(|s| s.list_tokens())
}

/// Whether protection is off, healthy, or degraded (login page missing).
pub fn check_protection_status() -> ProtectionStatus {
    STATE.with_borrow(|s| s.check_protection_status())
}

/// Whether the current caller may sync assets: either in the authorized set, or
/// a canister controller. The authorized set holds only the extra (non-controller)
/// principals — controllers are always allowed without being stored.
pub fn can_sync() -> bool {
    let caller = msg_caller();
    is_owner(&caller) || STATE.with_borrow(|s| s.is_authorized(&caller))
}

/// Whether `caller` administers this canister: a controller, or the configured
/// governance approver.
///
/// Under an SNS the two are different principals and both are needed. SNS
/// **root** is the sole controller of a dapp canister, but root only performs
/// canister management — it never relays an arbitrary method call. A proposal
/// that calls a method on this canister is executed by SNS **governance**,
/// calling directly, so governance is the principal that actually arrives here.
/// Treating the approver as an administrator is what lets a DAO manage its own
/// asset canister by proposal — notably `authorize`/`deauthorize`, without which
/// it could never grant or rotate a developer's sync access.
fn is_owner(caller: &Principal) -> bool {
    ic_cdk::api::is_controller(caller) || STATE.with_borrow(|s| s.is_governance_approver(caller))
}

// ───────── Governance mode (by-proposal deploys) ─────────

/// Sets (or clears, with `None`) the governance approver — the principal allowed
/// to commit a prepared state. `Some` puts the canister in by-proposal mode:
/// every sync then prepares instead of publishing. Controller-guarded at the
/// endpoint; refused while a batch is prepared.
pub fn set_governance(approver: Option<Principal>) {
    with_state_mut(|s| {
        if let Err(msg) = s.set_governance_approver(approver) {
            trap(&msg);
        }
    })
}

/// The configured governance approver, or `None` when by-proposal deploys are
/// off. Public: which principal may change this canister's content is exactly
/// the kind of thing an outside verifier should be able to check.
pub fn governance() -> Option<Principal> {
    STATE.with_borrow(|s| s.governance_approver())
}

/// Whether anything is prepared, and if so the hash committing it would produce.
///
/// A query, so treat it as a convenience for operators and voters rather than
/// proof: the binding check is the one `commit_proposed_state` makes on the
/// replicated path. The number to verify against source is still reproduced
/// locally with `state-hash-cli`.
pub fn proposed_state() -> ProposedState {
    STATE.with_borrow(|s| s.proposed_state())
}

/// Commits the prepared state, making it live. The single point at which served
/// content changes.
///
/// `state_hash_hex` is the proposal's payload: the 64-hex-character state hash
/// the committed canister must report, which a voter reproduces from source with
/// `state-hash-cli`. Guarded to the governance approver at the endpoint.
///
/// **Traps on every failure, and never returns an error.** SNS governance
/// discards a target method's reply (`canister_control.rs`: "any reply is
/// considered a success"), so a method that returned `Err` would have its
/// proposal recorded as *executed* while nothing happened. A trap is the only
/// failure this canister can report that governance will actually surface — and
/// it rolls the message back, so a rejected commit leaves the canister exactly
/// as it was.
pub fn commit_proposed_state(state_hash_hex: String) {
    let expected = governance::parse_state_hash(&state_hash_hex).unwrap_or_else(|e| trap(&e));
    with_state_mut(|s| {
        if let Err(msg) = s.commit_proposed_state(expected) {
            trap(&msg);
        }
    })
}

/// Renders `commit_proposed_state`'s payload for voters — the `validator_method`
/// of the SNS generic function. Read-only.
///
/// Must be an **update** method: an inter-canister call cannot reach a canister's
/// query entry point, so governance could not call a `#[query]` validator at all.
pub fn validate_commit_proposed_state(state_hash_hex: String) -> Result<String, String> {
    let expected = governance::parse_state_hash(&state_hash_hex)?;
    let rendered = hex::encode(expected);
    let Version {
        major,
        minor,
        patch,
    } = wire_types::VERSION;
    let version = format!("{major}.{minor}.{patch}");
    match STATE.with_borrow(|s| s.proposed_state()) {
        ProposedState::Staged {
            prospective_state_hash,
            changed_assets,
            ..
        } if prospective_state_hash == rendered => Ok(format!(
            "Commit the prepared frontend state.\n\n\
             State hash: {rendered}\n\
             Assets changed by this commit: {changed_assets}\n\n\
             Verify by reproducing the build from source and running \
             `state-hash <dist>`, built from this canister's own release \
             (the hash depends on it):\n\n\
             cargo install --git https://github.com/dfinity/certified-assets \
             --tag v{version} --locked state-hash-cli\n\n\
             It must print exactly the state hash above. After execution, \
             `state_hash()` on this canister returns the same value."
        )),
        ProposedState::Staged {
            prospective_state_hash,
            ..
        } => Err(format!(
            "the prepared batch commits to {prospective_state_hash}, not {rendered}"
        )),
        ProposedState::Preparing { .. } => {
            Err("a sync is still preparing; nothing is committable yet".to_string())
        }
        ProposedState::None => Err("no prepared batch to commit".to_string()),
    }
}

/// Renders a `set_governance` payload for voters — the `validator_method` of
/// the SNS generic function that wraps it, so a DAO can rotate or clear its own
/// approver by proposal (see [`validate_authorize`] for why one must exist).
///
/// Refuses while a batch is prepared, as `set_governance` itself does, so a
/// proposal that could only fail never reaches a vote.
pub fn validate_set_governance(approver: Option<Principal>) -> Result<String, String> {
    STATE.with_borrow(|s| {
        if s.proposed_state() != ProposedState::None {
            return Err(
                "a prepared batch is pending; commit or discard it before changing governance"
                    .to_string(),
            );
        }
        let current = match s.governance_approver() {
            Some(current) => current.to_string(),
            None => "none, by-proposal deploys are off".to_string(),
        };
        Ok(match approver {
            Some(approver) => format!(
                "Make {approver} the governance approver of this canister.\n\n\
                 Current approver: {current}.\n\n\
                 With an approver, every sync prepares instead of publishing, and \
                 only the approver can make a prepared state live."
            ),
            None => format!(
                "Clear the governance approver of this canister, turning \
                 by-proposal deploys off.\n\n\
                 Current approver: {current}.\n\n\
                 Afterwards a sync by any controller or authorized principal \
                 publishes immediately, with no proposal."
            ),
        })
    })
}

/// Discards the prepared state and frees the content it staged.
///
/// The escape hatch when a proposal is rejected or an upload is abandoned:
/// without it a prepared batch blocks every further sync. Guarded like a sync,
/// so the developer who prepared it can clean up without a proposal.
pub fn discard_proposed_state() {
    with_state_mut(|s| {
        s.discard_proposed_state();
    })
}

/// `#[update(guard = ...)]` guard restricting a call to the governance approver.
pub fn guard_is_governance() -> Result<(), String> {
    let caller = msg_caller();
    if STATE.with_borrow(|s| s.is_governance_approver(&caller)) {
        Ok(())
    } else {
        Err("Caller is not the governance approver.".to_string())
    }
}

/// `#[update(guard = ...)]` guard over every asset-sync operation.
pub fn guard_can_sync() -> Result<(), String> {
    if can_sync() {
        Ok(())
    } else {
        Err("Caller is not authorized to sync assets and is not a controller.".to_string())
    }
}

/// `#[update(guard = ...)]` guard restricting a call to this canister's
/// administrators: its controllers, plus the governance approver when one is
/// configured (see [`is_owner`]).
pub fn guard_is_controller() -> Result<(), String> {
    if is_owner(&msg_caller()) {
        Ok(())
    } else {
        Err("Caller is not a controller.".to_string())
    }
}

/// Recaptures the environment snapshot and re-certifies everything it touches:
/// every `text/html` asset (whose effective header set now carries the cookie)
/// and the redirect-rule entries (a 200-rewrite to an HTML asset borrows it).
/// Controller-guarded at the endpoint; icp-cli calls this during deploy once the
/// `PUBLIC_*` env vars are set.
///
/// Re-certification is staged across messages like the protection toggles, and
/// refused while a sync is in progress (a sync captures the env itself).
pub async fn refresh_env() {
    let env = CanisterEnv::load(); // replicated context — system API is readable
    let caller = msg_caller();
    let session_id = with_state_mut(|s| s.refresh_env(caller, &env, &SystemContext::new()))
        .unwrap_or_else(|msg| trap(&msg));
    run_maintenance(session_id).await;
}

/// Applies the install argument to a freshly installed canister.
///
/// Runs on install and on **reinstall**, never on upgrade — which is the whole
/// point. Stable state does not survive a reinstall, so a governed canister
/// would come back configured as an ordinary one, and on an SNS there is no
/// principal left who could fix that: root controls it but relays no method
/// call, and the approver it would need is the very thing that was lost. Taking
/// the configuration with the install closes that gap, and is also what lets an
/// SNS create a frontend canister already governed.
///
/// Deliberately not accepted on upgrade. The approver is ordinary stable state
/// and survives one untouched; threading it through `post_upgrade` would make
/// every routine upgrade a moment the setting could change, and leave "no
/// argument" ambiguous between *keep* and *clear*.
pub fn init(args: Option<InitArgs>) {
    let Some(args) = args else {
        return;
    };
    if let Some(mib) = args.stable_memory_bucket_mib {
        let pages = store::bucket_size_in_pages(&mib).unwrap_or_else(|e| trap(e));
        init_state_with_bucket_size(pages);
    }
    with_state_mut(|s| {
        for principal in args.authorize.into_iter().flatten() {
            s.authorize(principal);
        }
        if let Some(approver) = args.governance {
            // Infallible here in a way `set_governance` is not: a canister this
            // new has no prepared batch to strand.
            s.set_governance_approver(Some(approver))
                .expect("a freshly installed canister cannot have a prepared batch");
        }
    })
}

/// Installs a `State` whose stable memory uses `pages`-page buckets.
///
/// The bucket size is fixed when the `MemoryManager` header is first written,
/// which `State::default` does the first time anything touches `STATE`. So this
/// must run before any such access, and it uses `LocalKey::set`, which does not
/// run the lazy default. The size check guards that ordering: if the header
/// already exists, the requested size would be silently ignored, so trap
/// instead.
fn init_state_with_bucket_size(pages: u16) {
    use ic_stable_structures::{DefaultMemoryImpl, Memory};
    let memory = DefaultMemoryImpl::default();
    if memory.size() != 0 {
        trap("stable_memory_bucket_mib can only be applied to empty stable memory");
    }
    STATE.set(State::with_bucket_size(memory, pages));
}

/// Rebuilds derived heap state (the certified-response tree) from the durable
/// state already present in stable memory, then re-publishes `certified_data`.
///
/// There is no `pre_upgrade`: settings, asset metadata, and content live in
/// stable memory and survive the upgrade untouched. The authorized set is left
/// as-is; change it after upgrade via `authorize`/`deauthorize`.
///
/// The env cookie is *derived* heap state, wiped by the upgrade, so we recapture
/// it from the live system API and store it **before** the rebuild — otherwise
/// `post_upgrade_rebuild` would re-certify every HTML asset without the cookie
/// and it would silently vanish until the next `refresh_env`.
pub fn post_upgrade() {
    let env = CanisterEnv::load(); // replicated context — system API is readable
    with_state_mut(|s| {
        s.store_env(&env);
        s.post_upgrade_rebuild();
    });
}

/// Loops calling a state machine function until completion, periodically async-calling
/// self to reset the instruction counter when needed.
async fn loop_with_message_extension_until_completion<F, D, P, E>(compute_fn: F) -> Result<D, E>
where
    F: FnMut(P) -> ComputationStatus<D, P, E>,
    P: Default,
{
    loop_with_message_extension_from(P::default(), compute_fn).await
}

/// [`loop_with_message_extension_until_completion`], resuming from `progress`
/// rather than from the start.
async fn loop_with_message_extension_from<F, D, P, E>(
    mut progress: P,
    mut compute_fn: F,
) -> Result<D, E>
where
    F: FnMut(P) -> ComputationStatus<D, P, E>,
{
    const INSTRUCTION_THRESHOLD: u64 = 35_000_000_000; // At the time of writing, 40b instructions are the limit for single message

    loop {
        match compute_fn(progress) {
            ComputationStatus::Done(done) => return Ok(done),
            ComputationStatus::InProgress(p) => {
                progress = p;
                if ic_cdk::api::performance_counter(0) > INSTRUCTION_THRESHOLD {
                    // Reset instruction counter 0 by doing a bogus self-call
                    // (self-calls are most likely to be short-circuited by the scheduler so we don't incur more wait time than necessary)
                    let _ = ic_cdk::call::Call::bounded_wait(
                        ic_cdk::api::canister_self(),
                        "__this-FunctionDoes_not-Exist",
                    )
                    .await;
                }
            }
            ComputationStatus::Error(e) => return Err(e),
        }
    }
}
