use candid::Principal;
use canister_core::{
    AssetDetails, ByteBuf, CanisterConfig, ChunkId, ConfigUpdateResult, ExecuteOperationsArguments,
    HttpRequest, HttpResponse, InitArgs, IssueTokenArgs, ProposedState, ProtectionStatus,
    RedirectRule, StartSyncResult, TokenInfo, UploadAssetArguments, UploadChunksArguments, Version,
    guard_can_sync, guard_is_controller, guard_is_governance,
};
use ic_cdk::{init, post_upgrade, query, update};

// Runs on install and reinstall. Optional, so an ordinary `icp deploy` passes
// nothing and gets an unconfigured canister; an SNS reinstalling a governed
// frontend in place passes the approver and deploy principals here, because
// after the install there is no principal left who could set them.
#[init]
fn init(args: Option<InitArgs>) {
    canister_core::init(args);
}

#[post_upgrade]
fn post_upgrade() {
    canister_core::post_upgrade();
}

#[cfg(target_family = "wasm")]
#[used]
#[unsafe(link_section = "icp:public supported_certificate_versions")]
static CERTIFICATE_VERSIONS: [u8; 1] = *b"2"; // The canister supports v2 certificates, but not v1.

// Query methods

#[query]
fn version() -> Version {
    canister_core::version()
}

#[query]
fn get_asset_details(start_after: Option<String>) -> Vec<AssetDetails> {
    canister_core::get_asset_details(start_after)
}

#[query]
fn http_request(req: HttpRequest) -> HttpResponse {
    canister_core::http_request(req)
}

#[query]
fn get_redirect_rules(start_index: u64) -> Vec<RedirectRule> {
    canister_core::get_redirect_rules(start_index)
}

// Update methods

#[update(guard = "guard_is_controller")]
fn authorize(principal: Principal) {
    canister_core::authorize(principal)
}

#[update(guard = "guard_is_controller")]
fn deauthorize(principal: Principal) {
    canister_core::deauthorize(principal)
}

// Validators for the two methods above, so a DAO can manage its syncing
// principals by proposal: a generic nervous system function is rejected without
// a `validator_method_name`. Read-only, unguarded, and updates rather than
// queries because an inter-canister call cannot reach a query entry point.

#[update]
fn validate_authorize(principal: Principal) -> Result<String, String> {
    canister_core::validate_authorize(principal)
}

#[update]
fn validate_deauthorize(principal: Principal) -> Result<String, String> {
    canister_core::validate_deauthorize(principal)
}

// Recaptures the `PUBLIC_*` env vars + IC root key and re-certifies the `ic_env`
// cookie onto every HTML response. Any sync-authorized caller may trigger it
// (same guard as a sync) — only controllers can *change* the env vars, but an
// authorized syncer should be able to re-publish them. The env is also captured
// at the start of every sync, so this is only needed to publish an env-var
// change without a content sync.
#[update(guard = "guard_can_sync")]
async fn refresh_env() {
    canister_core::refresh_env().await
}

#[update]
fn list_authorized() -> Vec<Principal> {
    canister_core::list_authorized()
}

// The canister's canonical state hash: a SHA-256 over its served-content model
// (every asset's content_type/headers/encoding hashes + the redirect rules; see
// `state-hash`). Recomputed at the end of every final sync. Public and
// unguarded; an **update** (not a query) so the reply is consensus-backed and a
// third party can trust it against a hash they computed locally from the source
// build. Returns the cached value with no recomputation.
#[update]
fn state_hash() -> ByteBuf {
    canister_core::state_hash()
}

// The compression fingerprint of the client that last prepared every asset (see
// `asset-prep::canary`), or 32 zero bytes if none has. A syncing client reads it
// to decide whether it may trust unchanged uncompressed hashes to imply
// unchanged compressed bytes. A **query**: it only steers the client's own local
// work, so a stale read costs at worst some redundant preparation, never
// incorrect state — unlike `state_hash`, which a third party trusts.
#[query]
fn preparation_canary() -> ByteBuf {
    canister_core::preparation_canary()
}

// Whether the calling identity may sync assets (authorized or a controller).
// Lets a client check access up front instead of discovering it mid-sync.
#[query]
fn can_sync() -> bool {
    canister_core::can_sync()
}

#[update(guard = "guard_can_sync")]
fn start_sync() -> StartSyncResult {
    canister_core::start_sync()
}

#[update(guard = "guard_can_sync")]
fn upload_chunks(arg: UploadChunksArguments) -> Vec<ChunkId> {
    canister_core::upload_chunks(arg)
}

// Returns the canonical state hash on the call flagged `is_final` (`None`
// otherwise), so a finishing sync learns what it installed without a second
// round trip. Canister-reported: a self-consistency read, not verification.
#[update(guard = "guard_can_sync")]
async fn execute_operations(arg: ExecuteOperationsArguments) -> Option<ByteBuf> {
    canister_core::execute_operations(arg).await
}

// Writes one asset outside a sync. Discouraged — see `docs/site-files.md`:
// the asset is not in any build, so the state hash stops reproducing from
// source, and the next sync deletes it unless `_preserve` names it. Refused in
// by-proposal mode and while a sync is in progress.
#[update(guard = "guard_can_sync")]
async fn upload_asset(arg: UploadAssetArguments) -> ByteBuf {
    canister_core::upload_asset(arg).await
}

// Writes several assets outside a sync in one step: all of them land, or none
// do. `upload_asset` is this with a single entry, and the same caveats apply.
#[update(guard = "guard_can_sync")]
async fn upload_assets(assets: Vec<UploadAssetArguments>) -> ByteBuf {
    canister_core::upload_assets(assets).await
}

// Tells the canister how its group of canisters is configured: each one's
// custom domains, and which one is the group's Internet Identity derivation
// origin. The same payload goes unchanged to every canister it names; each
// rewrites its own `/.well-known/ii-alternative-origins`,
// `/.well-known/ii-derivation-origin` and `/.well-known/ic-domains` from it,
// in one `upload_assets`, so the same caveats apply. Returns `Err` with a code
// and a message, having written nothing, for a payload it cannot act on.
#[update(guard = "guard_can_sync")]
async fn on_config_update(config: Vec<(String, CanisterConfig)>) -> ConfigUpdateResult {
    canister_core::on_config_update(config).await
}

// ───────── Access protection ─────────
// Controller-only configuration for the "private app" gate. None of these touch
// the serving hot path; all serving (including login validation) stays in the
// `http_request` query.

#[update(guard = "guard_is_controller")]
async fn enable_protection(login_page: String) {
    canister_core::enable_protection(login_page).await
}

#[update(guard = "guard_is_controller")]
async fn disable_protection() {
    canister_core::disable_protection().await
}

#[update(guard = "guard_is_controller")]
async fn issue_token(args: IssueTokenArgs) -> String {
    canister_core::issue_token(args).await
}

#[update(guard = "guard_is_controller")]
fn revoke_token(label: String) {
    canister_core::revoke_token(label)
}

#[query(guard = "guard_is_controller")]
fn list_tokens() -> Vec<TokenInfo> {
    canister_core::list_tokens()
}

#[query(guard = "guard_is_controller")]
fn check_protection_status() -> ProtectionStatus {
    canister_core::check_protection_status()
}

// ───────── Governance mode (by-proposal deploys) ─────────
// Off unless an approver is set. With one, a sync prepares instead of
// publishing, and only the approver — an SNS/NNS governance canister executing
// an adopted proposal — can make the prepared state live.

#[query]
fn governance() -> Option<Principal> {
    canister_core::governance()
}

#[update(guard = "guard_is_controller")]
fn set_governance(approver: Option<Principal>) {
    canister_core::set_governance(approver)
}

// The validator for `set_governance` as an SNS generic function, so a DAO can
// rotate or clear its own approver by proposal. Read-only and unguarded, and an
// update for the same reason as the other validators.
#[update]
fn validate_set_governance(approver: Option<Principal>) -> Result<String, String> {
    canister_core::validate_set_governance(approver)
}

#[query]
fn proposed_state() -> ProposedState {
    canister_core::proposed_state()
}

// The target method of the SNS generic function. Traps on any failure: SNS
// governance discards the reply, so an `Err` return would be recorded as a
// successful execution. A trap is both the only failure governance surfaces and
// what rolls the whole commit back, leaving the canister untouched.
#[update(guard = "guard_is_governance")]
fn commit_proposed_state(state_hash_hex: String) {
    canister_core::commit_proposed_state(state_hash_hex)
}

// The generic function's validator, rendering the payload for voters. An update
// rather than a query because an inter-canister call cannot reach a query entry
// point, and unguarded because governance calls it while merely validating.
#[update]
fn validate_commit_proposed_state(state_hash_hex: String) -> Result<String, String> {
    canister_core::validate_commit_proposed_state(state_hash_hex)
}

// Guarded like a sync, so the developer who prepared a batch can clear it after
// a rejected proposal without needing another one.
#[update(guard = "guard_can_sync")]
fn discard_proposed_state() {
    canister_core::discard_proposed_state()
}

ic_cdk::export_candid!();

#[test]
fn candid_interface_compatibility() {
    use candid_parser::utils::{CandidSource, service_equal};
    use std::path::PathBuf;

    let new_interface = __export_service();

    // crates/canister -> crates -> workspace root, then certified-assets.did
    let old_interface = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../certified-assets.did");

    println!("Exported interface: {new_interface}");

    service_equal(
        CandidSource::Text(&new_interface),
        CandidSource::File(old_interface.as_path()),
    )
    .expect("The assets canister interface is not compatible with the certified-assets.did file");
}

/// `on_config_update`'s argument, written in Candid's text form the way the
/// docs show it and encoded against `certified-assets.did` the way a caller
/// holding the interface does, decodes into what the canister reads. A field
/// left out reads as `null`.
#[test]
fn on_config_update_argument_decodes_from_its_candid_text_form() {
    use candid_parser::utils::CandidSource;
    use canister_core::DerivationOrigin;
    use std::path::PathBuf;

    let did = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../certified-assets.did");
    let (env, actor) = CandidSource::File(did.as_path()).load().unwrap();
    let method = env
        .get_method(&actor.unwrap(), "on_config_update")
        .unwrap()
        .clone();
    let bytes = candid_parser::parse_idl_args(
        r#"(vec {
          record { "openhr"; record {
            canister_id = principal "uxrrr-q7777-77774-qaaaq-cai";
            domains = vec { "openhr.example.com"; "hr.example.com" };
          } };
          record { "launchpad"; record {
            canister_id = principal "uzt4z-lp777-77774-qaabq-cai";
            domains = vec {};
            derivation_origin = opt record { domain = opt "icp0.io" };
          } };
        })"#,
    )
    .unwrap()
    .to_bytes_with_types(&env, &method.args)
    .unwrap();

    let decoded: Vec<(String, CanisterConfig)> = candid::decode_one(&bytes).unwrap();
    assert_eq!(
        decoded,
        vec![
            (
                "openhr".to_string(),
                CanisterConfig {
                    canister_id: Principal::from_text("uxrrr-q7777-77774-qaaaq-cai").unwrap(),
                    domains: vec![
                        "openhr.example.com".to_string(),
                        "hr.example.com".to_string()
                    ],
                    derivation_origin: None,
                }
            ),
            (
                "launchpad".to_string(),
                CanisterConfig {
                    canister_id: Principal::from_text("uzt4z-lp777-77774-qaabq-cai").unwrap(),
                    domains: vec![],
                    derivation_origin: Some(DerivationOrigin {
                        domain: Some("icp0.io".to_string()),
                    }),
                }
            ),
        ]
    );
}
