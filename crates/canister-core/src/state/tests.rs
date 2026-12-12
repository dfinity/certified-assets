use crate::UploadChunksArguments;
use crate::http::{HttpRequest, HttpResponse};
use crate::protection::ProtectionStatus;
use crate::runtime::SystemContext;
use crate::state::State;
use crate::sync::{ComputationStatus, ExecuteOperationsProgress, SYNC_IDLE_TIMEOUT_NANOS};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use candid::Principal;
use ic_certification_testing::CertificateBuilder;
use ic_crypto_tree_hash::Digest;
use ic_http_certification::{Method, StatusCode};
use ic_stable_structures::DefaultMemoryImpl;
use serde_bytes::ByteBuf;
use sha2::Digest as Sha2Digest;
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use wire_types::{
    CreateAssetArguments, DeleteAssetArguments, Encoding, ExecuteOperationsArguments, Operation,
    SessionId, SetAssetContentArguments, SetAssetHeadersArguments, SetPreparationCanaryArguments,
    StartSyncResult,
};

// from ic-response-verification tests
const MAX_CERT_TIME_OFFSET_NS: u128 = 300_000_000_000;

/// Fixed "now" (ns) used as the `http_request` time argument in tests. Matches
/// [`mock_system_context`]; access protection compares token expiry
/// against it.
const TEST_NOW: u64 = 100_000_000_000;

fn some_principal() -> Principal {
    Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap()
}

/// Simulates a canister upgrade: drop the live `State` and rebuild a fresh one
/// over the same stable memory, running the post-upgrade derived-state rebuild —
/// exactly what the canister's `post_upgrade` does. Off-wasm `DefaultMemoryImpl`
/// is a shared `Rc<RefCell<Vec<u8>>>` handle, so the rebuilt state reads back the
/// data the original persisted. Roundtrip tests build their `State` with
/// `State::new(memory.clone())` so they can hand the same handle here.
fn upgrade(state: State, memory: DefaultMemoryImpl) -> State {
    drop(state);
    let mut restored = State::new(memory);
    restored.post_upgrade_rebuild();
    restored
}

fn mock_system_context() -> SystemContext {
    SystemContext {
        current_timestamp_ns: TEST_NOW,
    }
}

/// Synchronous test driver for incremental computations.
/// Loops calling a state machine function until completion.
/// Unlike the async version, this doesn't check instruction counters or make async calls.
fn run_computation_until_completion<F, D, P, E>(compute_fn: F) -> Result<D, E>
where
    F: FnMut(P) -> ComputationStatus<D, P, E>,
    P: Default,
{
    run_computation_from(P::default(), compute_fn)
}

/// [`run_computation_until_completion`], resuming from `progress`.
fn run_computation_from<F, D, P, E>(mut progress: P, mut compute_fn: F) -> Result<D, E>
where
    F: FnMut(P) -> ComputationStatus<D, P, E>,
{
    loop {
        match compute_fn(progress) {
            ComputationStatus::Done(done) => return Ok(done),
            ComputationStatus::InProgress(p) => {
                progress = p;
            }
            ComputationStatus::Error(e) => return Err(e),
        }
    }
}

pub fn verify_response(
    state: &State,
    request: &HttpRequest,
    response: &HttpResponse,
) -> anyhow::Result<bool> {
    let mut response = response.clone();
    let current_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let canister_id = Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap();
    let min_requested_verification_version: u16 = 2;

    // inject certificate into IC-Certificate header with 'certificate=::'
    let data = CertificateBuilder::new(
        &canister_id.to_string(),
        Digest(state.root_hash()).as_bytes(),
    )?
    .with_time(current_time)
    .build()?;
    let replacement_cert_value = BASE64.encode(&data.cbor_encoded_certificate);
    let (_, header_value) = response
        .headers
        .iter_mut()
        .find(|(header, _)| header == "IC-Certificate")
        .expect("HttpResponse is missing 'IC-Certificate' header");
    *header_value = header_value.replace(
        "certificate=::",
        &format!("certificate=:{replacement_cert_value}:"),
    );

    // actual verification
    let request = ic_http_certification::http::HttpRequest::builder()
        .with_method(Method::from_str(&request.method).unwrap())
        .with_url(&request.url)
        .with_headers(request.headers.clone())
        .with_body(request.body.as_slice())
        .build();
    let response = ic_http_certification::http::HttpResponse::builder()
        .with_status_code(StatusCode::from_u16(response.status_code).unwrap())
        .with_headers(response.headers)
        .with_body(&response.body[..])
        .with_upgrade(false)
        .build();
    Ok(ic_response_verification::verify_request_response_pair(
        request,
        response,
        canister_id.as_ref(),
        current_time,
        MAX_CERT_TIME_OFFSET_NS,
        &data.root_key,
        min_requested_verification_version.try_into().unwrap(),
    )
    .map(|res| res.response.is_some())?)
}

fn certified_http_request(state: &State, request: HttpRequest) -> HttpResponse {
    certified_http_request_at(state, request, TEST_NOW)
}

/// Like [`certified_http_request`] but with an explicit access-protection "now" (ns), for
/// exercising token expiry. The certificate itself is still minted at real
/// wall-clock time inside [`verify_response`].
fn certified_http_request_at(state: &State, request: HttpRequest, now: u64) -> HttpResponse {
    let response = state.http_request(request.clone(), &[], now);
    match verify_response(state, &request, &response) {
        Err(err) => {
            panic!("Response verification failed with error {err:?}. Response: {response:#?}")
        }
        Ok(success) => {
            if !success {
                panic!("Response verification failed. Response: {response:?}")
            }
        }
    }
    response
}

struct AssetBuilder {
    name: String,
    content_type: String,
    encodings: Vec<(Encoding, Vec<ByteBuf>)>,
    headers: Vec<(String, String)>,
}

impl AssetBuilder {
    fn new(name: impl AsRef<str>, content_type: impl AsRef<str>) -> Self {
        Self {
            name: name.as_ref().to_string(),
            content_type: content_type.as_ref().to_string(),
            encodings: vec![],
            headers: vec![],
        }
    }

    fn with_encoding(mut self, name: impl AsRef<str>, chunks: Vec<impl AsRef<[u8]>>) -> Self {
        let encoding = Encoding::from_token(name.as_ref())
            .unwrap_or_else(|| panic!("unsupported test encoding {:?}", name.as_ref()));
        self.encodings.push((
            encoding,
            chunks
                .into_iter()
                .map(|c| ByteBuf::from(c.as_ref().to_vec()))
                .collect(),
        ));
        self
    }

    fn with_header(mut self, header_key: &str, header_value: &str) -> Self {
        self.headers
            .push((header_key.to_string(), header_value.to_string()));
        self
    }
}

struct RequestBuilder {
    resource: String,
    method: String,
    headers: Vec<(String, String)>,
    body: ByteBuf,
    certificate_version: Option<u16>,
}

impl RequestBuilder {
    fn get(resource: impl AsRef<str>) -> Self {
        Self {
            resource: resource.as_ref().to_string(),
            method: "GET".to_string(),
            headers: vec![],
            body: ByteBuf::new(),
            certificate_version: Some(2),
        }
    }

    fn post(resource: impl AsRef<str>) -> Self {
        Self {
            method: "POST".to_string(),
            ..Self::get(resource)
        }
    }

    fn with_body(mut self, body: impl AsRef<[u8]>) -> Self {
        self.body = ByteBuf::from(body.as_ref().to_vec());
        self
    }

    fn with_header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.headers
            .push((name.as_ref().to_string(), value.as_ref().to_string()));
        self
    }

    fn with_certificate_version(mut self, version: u16) -> Self {
        self.certificate_version = Some(version);
        self
    }

    fn build(self) -> HttpRequest {
        HttpRequest {
            method: self.method,
            url: self.resource,
            headers: self.headers,
            body: self.body,
            certificate_version: self.certificate_version,
        }
    }
}

/// Starts a sync and returns its session id, panicking if the canister reports
/// `Busy` (no concurrent sync is expected in these single-threaded tests).
fn start_session(state: &mut State, ctx: &SystemContext) -> SessionId {
    match state.start_sync(some_principal(), ctx) {
        StartSyncResult::Started { session_id } => session_id,
        other => panic!("expected Started, got {other:?}"),
    }
}

/// Runs `operations` to completion in a single finalizing `execute_operations`
/// (`is_final: true`), the way a small sync would.
fn execute_all(
    state: &mut State,
    session_id: SessionId,
    operations: Vec<Operation>,
    ctx: &SystemContext,
) {
    run_computation_until_completion(|progress| {
        state.execute_operations(
            &ExecuteOperationsArguments {
                session_id,
                operations: operations.clone(),
                is_final: true,
            },
            progress,
            ctx,
        )
    })
    .unwrap();
}

fn create_assets(
    state: &mut State,
    system_context: &SystemContext,
    assets: Vec<AssetBuilder>,
) -> SessionId {
    let session_id = start_session(state, system_context);

    let operations = assemble_create_assets_and_set_contents_operations(
        state,
        system_context,
        assets,
        session_id,
    );

    execute_all(state, session_id, operations, system_context);

    session_id
}

fn assemble_create_assets_and_set_contents_operations(
    state: &mut State,
    system_context: &SystemContext,
    assets: Vec<AssetBuilder>,
    session_id: SessionId,
) -> Vec<Operation> {
    let mut operations = vec![];

    for asset in assets {
        if state.contains_asset(&asset.name) {
            operations.push(Operation::DeleteAsset(DeleteAssetArguments {
                key: asset.name.clone(),
            }));
        }
        operations.push(Operation::CreateAsset(CreateAssetArguments {
            key: asset.name.clone(),
            content_type: asset.content_type,
            headers: asset.headers,
        }));

        for (enc, chunks) in asset.encodings {
            // Chunk ids are not returned; they're the slot indices the canister
            // assigns in upload order. Mirror that: ids run from the current
            // staging length for as many chunks as we upload.
            let base = state.chunks().len() as u64;
            let chunk_ids: Vec<u64> = (base..base + chunks.len() as u64).collect();
            let mut hasher = sha2::Sha256::new();
            for chunk in &chunks {
                hasher.update(chunk);
            }
            let sha256 = ByteBuf::from(hasher.finalize().to_vec());
            // The canister trusts client-supplied hashes, so the helper plays the
            // plugin's role: hash the whole encoding and each chunk before upload.
            let chunk_sha256: Vec<ByteBuf> = chunks
                .iter()
                .map(|c| ByteBuf::from(sha2::Sha256::digest(c).to_vec()))
                .collect();
            state
                .upload_chunks(UploadChunksArguments { session_id, chunks }, system_context)
                .unwrap();

            operations.push(Operation::SetAssetContent({
                SetAssetContentArguments {
                    key: asset.name.clone(),
                    encoding: enc,
                    chunk_ids,
                    sha256,
                    chunk_sha256,
                }
            }));
        }
    }
    operations
}

/// The identity body served at `url`, or `None` if it isn't a 200.
fn body_of(state: &State, url: &str) -> Option<Vec<u8>> {
    let response = certified_http_request(
        state,
        RequestBuilder::get(url)
            .with_header("Accept-Encoding", "identity")
            .with_certificate_version(2)
            .build(),
    );
    (response.status_code == 200).then(|| response.body.to_vec())
}

/// Drives `upload_assets` the way the canister does: open the sync, apply every
/// operation without yielding, then run the state-hash recompute to completion.
/// `upload_asset` is this with a single entry.
fn upload_assets(
    state: &mut State,
    assets: Vec<wire_types::UploadAssetArguments>,
    ctx: &SystemContext,
) -> Result<[u8; 32], String> {
    let call = state.begin_upload_assets(some_principal(), assets, Vec::new(), ctx)?;
    let hashing = state.apply_upload_operations(&call, ctx)?;
    run_computation_from(hashing, |progress| {
        state.execute_operations(&call, progress, ctx)
    })
    .map(|hash| hash.expect("an upload is a final call, so it returns the hash"))
}

fn lookup_header<'a>(response: &'a HttpResponse, header: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find_map(|(h, v)| h.eq_ignore_ascii_case(header).then_some(v.as_str()))
}

fn set_root_spa_rule(state: &mut State, target: &str) {
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};
    let system_context = mock_system_context();
    let session_id = start_session(state, &system_context);
    let ops = vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
        rules: vec![RedirectRule {
            from: RulePattern::Subtree("/".into()),
            to: target.into(),
            status: 200,
            headers: vec![],
        }],
    })];
    execute_all(state, session_id, ops, &system_context);
}

fn set_exact_rewrite_rule(state: &mut State, from: &str, to: &str) {
    set_exact_rewrite_rules(state, &[(from, to)]);
}

fn set_exact_rewrite_rules(state: &mut State, pairs: &[(&str, &str)]) {
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};
    let system_context = mock_system_context();
    let session_id = start_session(state, &system_context);
    let rules = pairs
        .iter()
        .map(|(from, to)| RedirectRule {
            from: RulePattern::Exact((*from).into()),
            to: (*to).into(),
            status: 200,
            headers: vec![],
        })
        .collect();
    let ops = vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
        rules,
    })];
    execute_all(state, session_id, ops, &system_context);
}

/// Drives a maintenance job (a protection toggle or env refresh) the way the
/// canister does, without yielding.
fn run_maintenance(state: &mut State, session: Result<SessionId, String>) {
    let session_id = session.expect("maintenance job refused");
    run_computation_until_completion(|()| {
        state.maintenance_step(session_id, &mock_system_context())
    })
    .unwrap();
}

fn enable_protection(state: &mut State, login_page: &str) {
    let session =
        state.enable_protection(some_principal(), login_page.into(), &mock_system_context());
    run_maintenance(state, session);
}

fn disable_protection(state: &mut State) {
    let session = state.disable_protection(some_principal(), &mock_system_context());
    run_maintenance(state, session);
}

fn refresh_env(state: &mut State, env: &crate::runtime::CanisterEnv) {
    let session = state.refresh_env(some_principal(), env, &mock_system_context());
    run_maintenance(state, session);
}

/// A sync that captures `env` at its start, as the canister's `start_sync`
/// does, and changes nothing else.
fn capture_env_in_sync(state: &mut State, env: &crate::runtime::CanisterEnv) {
    let ctx = mock_system_context();
    let session_id = start_session(state, &ctx);
    state.capture_env_at_sync_start(env);
    execute_all(state, session_id, vec![], &ctx);
}

mod sync {
    use super::*;

    #[test]
    fn can_create_assets_using_batch_api() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        let session_id = create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY]),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), BODY);

        // The finalizing execute_operations ended the sync, so the session id is no
        // longer valid for further chunk uploads.
        let error_msg = state
            .upload_chunks(
                UploadChunksArguments {
                    session_id,
                    chunks: vec![ByteBuf::new()],
                },
                &system_context,
            )
            .unwrap_err();

        let expected = "no active sync";
        assert!(
            error_msg.contains(expected),
            "expected '{expected}' error, got: {error_msg}"
        );
    }

    #[test]
    fn second_sync_rejected_while_first_is_active() {
        // A different principal cannot start a sync while another's is in progress
        // and not yet stale.
        let mut state = State::default();
        let system_context = mock_system_context();

        let owner_a = some_principal();
        let owner_b = Principal::from_text("aaaaa-aa").unwrap();
        assert_ne!(owner_a, owner_b);

        let StartSyncResult::Started { .. } = state.start_sync(owner_a, &system_context) else {
            panic!("first start_sync should succeed");
        };

        match state.start_sync(owner_b, &system_context) {
            StartSyncResult::Busy { owner, .. } => assert_eq!(owner, owner_a),
            other => panic!("expected Busy, got {other:?}"),
        }
    }

    #[test]
    fn owner_can_reclaim_their_own_sync_immediately() {
        // The same principal restarting (e.g. retrying a failed deploy) reclaims
        // its own non-stale sync and gets a fresh, monotonically larger id.
        let mut state = State::default();
        let system_context = mock_system_context();
        let owner = some_principal();

        let id1 = start_session(&mut state, &system_context);
        let id2 = match state.start_sync(owner, &system_context) {
            StartSyncResult::Started { session_id } => session_id,
            other => panic!("expected Started, got {other:?}"),
        };
        assert!(id2 > id1, "session ids must be monotonic: {id2} > {id1}");
    }

    #[test]
    fn stale_sync_can_be_reclaimed_by_another_principal() {
        // After the idle timeout, a different principal may take over an abandoned
        // sync. Reclaiming clears the previous session's staged chunks.
        let mut state = State::default();
        let mut system_context = mock_system_context();
        let owner_b = Principal::from_text("aaaaa-aa").unwrap();

        let id1 = start_session(&mut state, &system_context);

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        state
            .upload_chunks(
                UploadChunksArguments {
                    session_id: id1,
                    chunks: vec![ByteBuf::from(BODY.to_vec())],
                },
                &system_context,
            )
            .unwrap();
        assert!(!state.chunks().is_empty(), "chunk should be staged");

        // Advance past the idle timeout, then a different principal reclaims it.
        system_context.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS + 1;
        match state.start_sync(owner_b, &system_context) {
            StartSyncResult::Started { session_id } => assert!(session_id > id1),
            other => panic!("expected Started, got {other:?}"),
        }
        assert!(
            state.chunks().is_empty(),
            "reclaim must drop the previous session's chunks"
        );

        // The old session id is no longer valid.
        let err = state
            .upload_chunks(
                UploadChunksArguments {
                    session_id: id1,
                    chunks: vec![ByteBuf::from(BODY.to_vec())],
                },
                &system_context,
            )
            .unwrap_err();
        assert!(err.contains("no active sync"), "got: {err}");
    }

    #[test]
    fn active_sync_idle_clock_resets_on_each_call() {
        // Staleness is measured from the last call, not from sync start: a deploy
        // that keeps making calls must never become reclaimable, however long it
        // runs in total. Without the touch_session reset a different principal
        // could steal an actively-progressing sync mid-flight.
        let mut state = State::default();
        let mut system_context = mock_system_context();
        let owner_b = Principal::from_text("aaaaa-aa").unwrap();

        let session_id = start_session(&mut state, &system_context);

        // Advance to just under the timeout, then make a call that touches the
        // session and resets its idle clock.
        system_context.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS - 1;
        state
            .upload_chunks(
                UploadChunksArguments {
                    session_id,
                    chunks: vec![ByteBuf::from(b"x".to_vec())],
                },
                &system_context,
            )
            .unwrap();

        // Advance again by just under the timeout. Total elapsed since start now
        // far exceeds the timeout, but only `TIMEOUT - 1` has passed since the
        // last call, so the sync is still active and a different principal is
        // refused rather than allowed to reclaim it.
        system_context.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS - 1;
        match state.start_sync(owner_b, &system_context) {
            StartSyncResult::Busy { owner, .. } => assert_eq!(owner, some_principal()),
            other => {
                panic!("expected Busy while the sync is being actively touched, got {other:?}")
            }
        }
    }

    #[test]
    fn reclaim_boundary_is_inclusive_at_the_idle_timeout() {
        // The reclaim guard is `idle >= SYNC_IDLE_TIMEOUT_NANOS`: a different
        // principal is refused one nanosecond before the timeout and reclaims at
        // exactly the timeout.
        let owner_b = Principal::from_text("aaaaa-aa").unwrap();

        // Just under the timeout: still Busy.
        {
            let mut state = State::default();
            let mut system_context = mock_system_context();
            start_session(&mut state, &system_context);
            system_context.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS - 1;
            match state.start_sync(owner_b, &system_context) {
                StartSyncResult::Busy { .. } => {}
                other => panic!("expected Busy one ns before the timeout, got {other:?}"),
            }
        }

        // Exactly at the timeout: reclaimable.
        {
            let mut state = State::default();
            let mut system_context = mock_system_context();
            let id1 = start_session(&mut state, &system_context);
            system_context.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS;
            match state.start_sync(owner_b, &system_context) {
                StartSyncResult::Started { session_id } => assert!(session_id > id1),
                other => panic!("expected Started at exactly the timeout, got {other:?}"),
            }
        }
    }

    #[test]
    fn busy_reports_holders_idle_seconds() {
        // The Busy variant reports how long the holder has been idle, in whole
        // seconds (sub-second nanos truncated toward zero).
        let mut state = State::default();
        let mut system_context = mock_system_context();
        let owner_b = Principal::from_text("aaaaa-aa").unwrap();

        start_session(&mut state, &system_context);

        // 5.5s of idle time, still under the timeout; the reported value truncates
        // to whole seconds.
        system_context.current_timestamp_ns += 5_500_000_000;
        match state.start_sync(owner_b, &system_context) {
            StartSyncResult::Busy {
                owner,
                idle_for_secs,
            } => {
                assert_eq!(owner, some_principal());
                assert_eq!(idle_for_secs, 5);
            }
            other => panic!("expected Busy, got {other:?}"),
        }
    }

    /// One asset, so a sync has something to hash and a later mutation is
    /// observable.
    fn seed_one_asset(state: &mut State, ctx: &SystemContext) {
        create_assets(
            state,
            ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"benign"]),
            ],
        );
    }

    /// A call that deletes the seeded asset and does *not* finalize — the stand-in
    /// for a long, still-suspended `execute_operations`.
    fn mutating_call(session_id: SessionId) -> ExecuteOperationsArguments {
        ExecuteOperationsArguments {
            session_id,
            operations: vec![Operation::DeleteAsset(DeleteAssetArguments {
                key: "/index.html".to_string(),
            })],
            is_final: false,
        }
    }

    /// Takes the first step of `arg`, returning the progress the driver would
    /// carry across its next self-call — i.e. leaves the call suspended.
    fn suspend_after_first_step(
        state: &mut State,
        arg: &ExecuteOperationsArguments,
        ctx: &SystemContext,
    ) -> ExecuteOperationsProgress {
        match state.execute_operations(arg, ExecuteOperationsProgress::Starting, ctx) {
            ComputationStatus::InProgress(p) => p,
            other => panic!("expected the first step to yield, got {other:?}"),
        }
    }

    /// Steps `arg` until it enters the hashing phase and returns there, leaving
    /// the session flagged `finalizing` with the hash only partly folded.
    fn advance_into_hashing(
        state: &mut State,
        arg: &ExecuteOperationsArguments,
        ctx: &SystemContext,
    ) -> ExecuteOperationsProgress {
        let mut progress = ExecuteOperationsProgress::Starting;
        loop {
            match state.execute_operations(arg, progress, ctx) {
                ComputationStatus::InProgress(
                    p @ ExecuteOperationsProgress::HashingState { .. },
                ) => {
                    return p;
                }
                ComputationStatus::InProgress(p) => progress = p,
                other => panic!("expected to reach the hashing phase, got {other:?}"),
            }
        }
    }

    #[test]
    fn operations_cannot_land_after_their_sync_finalized() {
        // Two `execute_operations` calls can be in flight on the same session at
        // once: each yields to a self-call between steps, and progress rides in a
        // local, not in `State`. If a suspended call could resume after another
        // one finalized the sync, its mutations would land *after* the hash was
        // cached — the canister would keep reporting a hash that no longer
        // describes what it serves.
        let mut state = State::default();
        let ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);

        let session_id = start_session(&mut state, &ctx);
        let mutating = mutating_call(session_id);
        let mutating_progress = suspend_after_first_step(&mut state, &mutating, &ctx);

        // A second call finalizes the same session end to end while the first is
        // suspended.
        let finalizing = ExecuteOperationsArguments {
            session_id,
            operations: vec![],
            is_final: true,
        };
        let hash = run_computation_until_completion(|progress| {
            state.execute_operations(&finalizing, progress, &ctx)
        })
        .unwrap()
        .expect("the finalizing call reports the hash");
        assert_eq!(state.cached_state_hash(), hash);

        // The suspended call resumes into a finished sync and must be refused.
        match state.execute_operations(&mutating, mutating_progress, &ctx) {
            ComputationStatus::Error(e) => assert!(e.contains("no active sync"), "got: {e}"),
            other => panic!("expected the resumed call to be refused, got {other:?}"),
        }
        assert!(
            state.contains_asset(&"/index.html".to_string()),
            "the refused operation must not have been applied"
        );
        assert_eq!(
            state.cached_state_hash(),
            hash,
            "the cached hash must still describe the served state"
        );

        // Finalization released the lock, so a fresh sync starts normally.
        start_session(&mut state, &ctx);
    }

    #[test]
    fn operations_are_refused_while_the_sync_is_finalizing() {
        // Same race, but the suspended call resumes *during* the staged hashing
        // rather than after it: the hasher walks the keyspace across messages, so
        // a mutation here would be folded in only partially.
        let mut state = State::default();
        let ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);

        let session_id = start_session(&mut state, &ctx);
        let mutating = mutating_call(session_id);
        let mutating_progress = suspend_after_first_step(&mut state, &mutating, &ctx);

        let finalizing = ExecuteOperationsArguments {
            session_id,
            operations: vec![],
            is_final: true,
        };
        let hashing_progress = advance_into_hashing(&mut state, &finalizing, &ctx);

        match state.execute_operations(&mutating, mutating_progress, &ctx) {
            ComputationStatus::Error(e) => assert!(e.contains("finalizing"), "got: {e}"),
            other => panic!("expected the resumed call to be refused, got {other:?}"),
        }
        assert!(
            state.contains_asset(&"/index.html".to_string()),
            "the refused operation must not have been applied"
        );

        // Chunk uploads are refused for the same reason.
        let err = state
            .upload_chunks(
                UploadChunksArguments {
                    session_id,
                    chunks: vec![ByteBuf::from(b"x".to_vec())],
                },
                &ctx,
            )
            .unwrap_err();
        assert!(err.contains("finalizing"), "got: {err}");

        // The finalization itself still completes (resuming where it was parked —
        // a *new* call can't even start against a finalizing session).
        let mut progress = hashing_progress;
        loop {
            match state.execute_operations(&finalizing, progress, &ctx) {
                ComputationStatus::InProgress(p) => progress = p,
                ComputationStatus::Done(hash) => {
                    assert_eq!(
                        hash.expect("the finalizing call reports the hash"),
                        state.cached_state_hash()
                    );
                    break;
                }
                ComputationStatus::Error(e) => panic!("finalization should complete, got {e}"),
            }
        }
    }

    #[test]
    fn finalizing_sync_blocks_even_its_own_owner() {
        // The owner may normally reclaim their own sync immediately. That has to
        // yield while the hash is being computed, or the owner's next deploy could
        // mutate the very state the staged hasher is walking.
        let mut state = State::default();
        let ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);

        let session_id = start_session(&mut state, &ctx);
        let finalizing = ExecuteOperationsArguments {
            session_id,
            operations: vec![],
            is_final: true,
        };
        advance_into_hashing(&mut state, &finalizing, &ctx);

        match state.start_sync(some_principal(), &ctx) {
            StartSyncResult::Busy { owner, .. } => assert_eq!(owner, some_principal()),
            other => panic!("expected Busy while finalizing, got {other:?}"),
        }
    }

    #[test]
    fn stale_finalizing_sync_is_still_reclaimable() {
        // `finalizing` is cleared only by the finalization that set it, so without
        // an escape a finalization that dies mid-flight (a trap in a later hashing
        // step, out of cycles, a dropped callback) would wedge the sync lock until
        // the next upgrade. The idle timeout is that escape.
        let mut state = State::default();
        let mut ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);

        let session_id = start_session(&mut state, &ctx);
        let finalizing = ExecuteOperationsArguments {
            session_id,
            operations: vec![],
            is_final: true,
        };
        advance_into_hashing(&mut state, &finalizing, &ctx);
        // ...and now the call never comes back.

        ctx.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS;
        match state.start_sync(some_principal(), &ctx) {
            StartSyncResult::Started { session_id: id } => assert!(id > session_id),
            other => panic!("expected a stale finalizing sync to be reclaimable, got {other:?}"),
        }
    }

    #[test]
    fn starting_a_sync_invalidates_the_cached_hash() {
        // The lock only keeps mutations out of the *hashing* phase. Everything
        // before it — a sync's ordinary, non-final operations — changes served
        // content while the cached digest still describes the state before the
        // sync. Reporting that stale hash would let a verifier reproduce `dist/`
        // from clean source, match the canister, and be wrong; so a sync start
        // drops it, and only finalization puts a real one back.
        let mut state = State::default();
        let ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);
        assert_ne!(
            state.cached_state_hash(),
            [0u8; 32],
            "the seeding sync should have cached a hash"
        );

        start_session(&mut state, &ctx);
        assert_eq!(
            state.cached_state_hash(),
            [0u8; 32],
            "a sync may mutate from its first call, so the old hash must go"
        );
    }

    #[test]
    fn abandoned_sync_leaves_no_hash_for_the_content_it_changed() {
        // The concrete attack the invalidation closes: apply a mutation with
        // `is_final: false` and walk away. The asset is served immediately, and
        // without invalidation `state_hash` would keep reporting the pre-sync
        // hash for as long as nobody syncs again.
        let mut state = State::default();
        let ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);
        let clean_hash = state.cached_state_hash();

        let session_id = start_session(&mut state, &ctx);
        let mutating = mutating_call(session_id);
        run_computation_until_completion(|progress| {
            state.execute_operations(&mutating, progress, &ctx)
        })
        .unwrap();
        // ...and the sync is never finalized.

        assert!(
            !state.contains_asset(&"/index.html".to_string()),
            "the non-final operation is served straight away"
        );
        assert_ne!(
            state.cached_state_hash(),
            clean_hash,
            "the canister must not vouch for content it no longer serves"
        );
        assert_eq!(state.cached_state_hash(), [0u8; 32]);
    }

    #[test]
    fn abandoned_hashing_cannot_disturb_the_sync_that_replaced_it() {
        // The flip side of the reclaim above: if the abandoned finalization does
        // eventually resume, it must not cache a hash computed over state the new
        // sync has since changed, nor tear down the new sync's session.
        let mut state = State::default();
        let mut ctx = mock_system_context();
        seed_one_asset(&mut state, &ctx);

        let session_id = start_session(&mut state, &ctx);
        let finalizing = ExecuteOperationsArguments {
            session_id,
            operations: vec![],
            is_final: true,
        };
        let hashing_progress = advance_into_hashing(&mut state, &finalizing, &ctx);

        ctx.current_timestamp_ns += SYNC_IDLE_TIMEOUT_NANOS;
        let new_session_id = start_session(&mut state, &ctx);

        match state.execute_operations(&finalizing, hashing_progress, &ctx) {
            ComputationStatus::Error(e) => assert!(e.contains("superseded"), "got: {e}"),
            other => panic!("expected the superseded hashing step to be refused, got {other:?}"),
        }
        assert_eq!(
            state.cached_state_hash(),
            [0u8; 32],
            "a superseded finalization must not publish a hash; the replacement \
             sync's invalidation stands until that sync finalizes"
        );
        assert!(
            state
                .upload_chunks(
                    UploadChunksArguments {
                        session_id: new_session_id,
                        chunks: vec![ByteBuf::from(b"x".to_vec())],
                    },
                    &ctx,
                )
                .is_ok(),
            "the replacement session must survive the superseded finalization"
        );
    }
}

mod hashing {
    use super::*;

    /// Whole-encoding SHA-256 over `chunks` concatenated, as the plugin computes it.
    fn whole_sha(chunks: &[&[u8]]) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize().into()
    }

    fn chunk_sha(chunk: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(chunk).into()
    }

    #[test]
    fn state_hash_is_zero_before_any_sync() {
        let state = State::default();
        assert_eq!(state.cached_state_hash(), [0u8; 32]);
    }

    #[test]
    fn state_hash_matches_manifest_digest_single_chunk() {
        use state_hash::{Manifest, ManifestAsset, ManifestEncoding, digest};

        let mut state = State::default();
        let ctx = mock_system_context();

        const BODY: &[u8] = b"hello world";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_header("Cache-Control", "max-age=60")
                    .with_encoding("identity", vec![BODY]),
            ],
        );

        let cached = state.cached_state_hash();
        assert_ne!(cached, [0u8; 32], "the hash is cached after a final sync");

        // Independently rebuild the manifest the offline verifier would and digest
        // it with the `state-hash` crate. This is the cross-implementation contract:
        // the canister's streamed hash over stored state must equal the one-shot
        // digest over the same logical content.
        let expected = digest(&Manifest {
            assets: vec![ManifestAsset {
                key: "/index.html".to_string(),
                content_type: "text/html".to_string(),
                headers: vec![("Cache-Control".to_string(), "max-age=60".to_string())],
                encodings: vec![ManifestEncoding::single_chunk(
                    Encoding::Identity,
                    whole_sha(&[BODY]),
                    BODY.len() as u64,
                )],
            }],
            redirect_rules: vec![],
        });
        assert_eq!(cached, expected);

        // Staged finalization (HashingState) and the one-shot recompute agree.
        assert_eq!(state.recompute_state_hash(), cached);
    }

    #[test]
    fn state_hash_folds_per_chunk_hashes_for_multi_chunk() {
        use state_hash::{Manifest, ManifestAsset, ManifestChunk, ManifestEncoding, digest};

        let mut state = State::default();
        let ctx = mock_system_context();

        const C0: &[u8] = b"first-chunk-bytes";
        const C1: &[u8] = b"second-chunk";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );

        let cached = state.cached_state_hash();
        let expected = digest(&Manifest {
            assets: vec![ManifestAsset {
                key: "/big.bin".to_string(),
                content_type: "application/octet-stream".to_string(),
                headers: vec![],
                encodings: vec![ManifestEncoding::multi_chunk(
                    Encoding::Identity,
                    whole_sha(&[C0, C1]),
                    vec![
                        ManifestChunk {
                            len: C0.len() as u32,
                            sha256: chunk_sha(C0),
                        },
                        ManifestChunk {
                            len: C1.len() as u32,
                            sha256: chunk_sha(C1),
                        },
                    ],
                )],
            }],
            redirect_rules: vec![],
        });
        assert_eq!(cached, expected);
    }

    #[test]
    fn state_hash_changes_when_content_changes() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/a.txt", "text/plain").with_encoding("identity", vec![b"v1"])],
        );
        let before = state.cached_state_hash();

        // Re-sync the same key with different bytes.
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/a.txt", "text/plain")
                    .with_encoding("identity", vec![b"v2-different"]),
            ],
        );
        let after = state.cached_state_hash();

        assert_ne!(
            before, after,
            "different content yields a different state hash"
        );
    }

    #[test]
    fn state_hash_survives_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"hi"]),
            ],
        );
        let before = state.cached_state_hash();
        assert_ne!(before, [0u8; 32]);

        // The cached hash lives in stable memory, so it survives the upgrade without
        // a recompute (no sync runs during post_upgrade_rebuild).
        let restored = upgrade(state, memory);
        assert_eq!(restored.cached_state_hash(), before);
    }

    /// The recorded compression fingerprint must outlive an upgrade, or every
    /// patch release would look like a compressor change to the next sync and
    /// re-upload every asset. Unset until a client records one.
    #[test]
    fn preparation_canary_survives_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();

        assert_eq!(
            state.preparation_canary(),
            [0u8; 32],
            "a canister nobody has synced reports the unknown canary"
        );

        let canary = [7u8; 32];
        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetPreparationCanary(
                SetPreparationCanaryArguments {
                    canary: ByteBuf::from(canary.to_vec()),
                },
            )],
            &ctx,
        );
        assert_eq!(state.preparation_canary(), canary);

        let restored = upgrade(state, memory);
        assert_eq!(restored.preparation_canary(), canary);
    }

    /// A malformed canary is rejected rather than silently truncated — a wrong
    /// value here would make a client trust encodings it shouldn't.
    #[test]
    fn preparation_canary_rejects_wrong_length() {
        let mut state = State::new(DefaultMemoryImpl::default());
        let ctx = mock_system_context();
        let session_id = start_session(&mut state, &ctx);

        let err = run_computation_until_completion(|progress| {
            state.execute_operations(
                &ExecuteOperationsArguments {
                    session_id,
                    operations: vec![Operation::SetPreparationCanary(
                        SetPreparationCanaryArguments {
                            canary: ByteBuf::from(vec![1u8; 16]),
                        },
                    )],
                    is_final: true,
                },
                progress,
                &ctx,
            )
        })
        .expect_err("a 16-byte canary must be rejected");
        assert!(err.contains("32 bytes"), "got: {err}");
        assert_eq!(state.preparation_canary(), [0u8; 32]);
    }

    /// Drives an `asset-prep` `PreparedProject` into `state` the way a real sync
    /// does: CreateAsset + per-encoding upload/SetAssetContent + SetRedirectRules,
    /// in one finalizing call. Mirrors the sync plugin's build_operations/pack so
    /// the resulting stored state is what a real deploy would leave.
    fn apply_prepared(
        state: &mut State,
        ctx: &SystemContext,
        prepared: &asset_prep::PreparedProject,
    ) {
        let session_id = start_session(state, ctx);
        let mut operations = vec![];
        for pa in &prepared.assets {
            operations.push(Operation::CreateAsset(CreateAssetArguments {
                key: pa.key.clone(),
                content_type: pa.content_type.clone(),
                headers: pa.headers.clone(),
            }));
            for enc in &pa.encodings {
                // Stage this encoding's chunks; ids are their staging slots.
                let base = state.chunks().len() as u64;
                let chunk_ids: Vec<u64> = (base..base + enc.chunks.len() as u64).collect();
                let chunks: Vec<ByteBuf> = enc
                    .chunks
                    .iter()
                    .map(|c| ByteBuf::from(c.data.clone()))
                    .collect();
                state
                    .upload_chunks(UploadChunksArguments { session_id, chunks }, ctx)
                    .unwrap();
                operations.push(Operation::SetAssetContent(SetAssetContentArguments {
                    key: pa.key.clone(),
                    encoding: enc.encoding,
                    chunk_ids,
                    sha256: ByteBuf::from(enc.sha256.to_vec()),
                    chunk_sha256: enc
                        .chunks
                        .iter()
                        .map(|c| ByteBuf::from(c.sha256.to_vec()))
                        .collect(),
                }));
            }
        }
        operations.push(Operation::SetRedirectRules(
            wire_types::SetRedirectRulesArguments {
                rules: prepared.redirect_rules.clone(),
            },
        ));
        execute_all(state, session_id, operations, ctx);
    }

    /// The decisive cross-implementation contract: a canister populated by a sync of
    /// `dist/` reports the **same** state hash the offline verifier computes from
    /// that same `dist/`. Covers real compressed encodings, a multi-file project,
    /// redirect rules, and the injected branded 404 — the cases the unit tests of
    /// each side don't exercise together.
    #[test]
    fn state_hash_matches_asset_prep_over_a_real_dist() {
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let write = |rel: &str, bytes: &[u8]| {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        };
        // A compressible HTML page (gets gzip + brotli), a CSS file, an
        // incompressible binary, plus `_headers` and `_redirects`.
        write(
            "index.html",
            "<!DOCTYPE html><h1>hello</h1>\n".repeat(50).as_bytes(),
        );
        write("assets/app.css", "body{color:red}\n".repeat(80).as_bytes());
        write(
            "img/logo.png",
            &(0u8..=255).cycle().take(4096).collect::<Vec<u8>>(),
        );
        write("_headers", b"/*\n  X-Frame-Options: DENY\n");
        write("_redirects", b"/old /new 301\n");

        let dir_str = dir.path().to_str().unwrap();
        let prepared = asset_prep::prepare_project(dir_str, &asset_prep::Compressors::canonical())
            .expect("prepare project");

        let mut state = State::default();
        let ctx = mock_system_context();
        apply_prepared(&mut state, &ctx, &prepared);

        let canister_hash = state.cached_state_hash();
        let verifier_hash =
            asset_prep::state_hash_for_dir(dir_str, &asset_prep::Compressors::canonical())
                .expect("verifier hash");
        assert_eq!(
            hex::encode(canister_hash),
            hex::encode(verifier_hash),
            "canister state hash must equal the offline verifier's hash of the same dist/"
        );
        assert_ne!(canister_hash, [0u8; 32]);
    }

    /// An `upload_asset` is stored exactly as a sync of the same file would
    /// store it, chunk layout included, so the canister's state hash matches
    /// the verifier's for a `dist/` that holds the file. Covers a file over one
    /// chunk, split at `MAX_CHUNK_SIZE`, and an empty file, stored as one empty
    /// chunk.
    #[test]
    fn upload_asset_stores_the_chunk_layout_a_sync_would() {
        use std::fs;

        let big: Vec<u8> = (0u8..=255)
            .cycle()
            .take(wire_types::MAX_CHUNK_SIZE + 1000)
            .collect();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("index.html"), b"<h1>hi</h1>").unwrap();
        fs::write(dir.path().join("big.bin"), &big).unwrap();
        fs::write(dir.path().join("empty.txt"), b"").unwrap();
        let dir_str = dir.path().to_str().unwrap();
        // Identity only: an upload stores no compressed encodings.
        let compressors = asset_prep::Compressors::none();
        let prepared = asset_prep::prepare_project(dir_str, &compressors).unwrap();
        let big_chunks = prepared
            .assets
            .iter()
            .find(|a| a.key == "/big.bin")
            .unwrap()
            .encodings[0]
            .chunks
            .len();
        assert_eq!(big_chunks, 2, "the fixture must span two chunks");

        // Sync everything but the two files, then upload those.
        let mut synced_first = prepared.clone();
        synced_first
            .assets
            .retain(|a| a.key != "/big.bin" && a.key != "/empty.txt");
        let mut state = State::default();
        let ctx = mock_system_context();
        apply_prepared(&mut state, &ctx, &synced_first);
        for (key, content) in [("/big.bin", &big[..]), ("/empty.txt", &b""[..])] {
            let asset = prepared.assets.iter().find(|a| a.key == key).unwrap();
            upload_assets(
                &mut state,
                vec![wire_types::UploadAssetArguments {
                    key: key.to_string(),
                    content_type: asset.content_type.clone(),
                    headers: asset.headers.clone(),
                    content: ByteBuf::from(content.to_vec()),
                }],
                &ctx,
            )
            .unwrap();
        }

        let verifier_hash = asset_prep::state_hash_for_dir(dir_str, &compressors).unwrap();
        assert_eq!(
            hex::encode(state.cached_state_hash()),
            hex::encode(verifier_hash)
        );
    }
}

mod serving {
    use super::*;

    #[test]
    fn serve_correct_encoding() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const IDENTITY_BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        const GZIP_BODY: &[u8] = b"this is 'gzipped' content";
        const BROTLI_BODY: &[u8] = b"this is 'brotli' content";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![IDENTITY_BODY])
                    .with_encoding("gzip", vec![GZIP_BODY])
                    .with_encoding("br", vec![BROTLI_BODY]),
                AssetBuilder::new("/no-encoding.html", "text/html"),
            ],
        );

        // Identity is served verbatim and carries NO `content-encoding` header (the
        // `identity` token is not a valid response value).
        let identity_response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(identity_response.status_code, 200);
        assert_eq!(identity_response.body.as_ref(), IDENTITY_BODY);
        assert_eq!(lookup_header(&identity_response, "content-encoding"), None);
        assert!(lookup_header(&identity_response, "IC-Certificate").is_some());

        let gzip_response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(gzip_response.status_code, 200);
        assert_eq!(gzip_response.body.as_ref(), GZIP_BODY);
        assert_eq!(
            lookup_header(&gzip_response, "content-encoding"),
            Some("gzip")
        );
        assert!(lookup_header(&gzip_response, "IC-Certificate").is_some());

        // Brotli is selected and labelled `br`, including from a weighted, multi-coding
        // Accept-Encoding header (the `;q=` parsing that previously matched nothing).
        let brotli_response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "br;q=1.0, gzip;q=0.8")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(brotli_response.status_code, 200);
        assert_eq!(brotli_response.body.as_ref(), BROTLI_BODY);
        assert_eq!(
            lookup_header(&brotli_response, "content-encoding"),
            Some("br")
        );
        assert!(lookup_header(&brotli_response, "IC-Certificate").is_some());

        // An asset with no encodings has nothing to serve → the built-in certified
        // 404 (no rule occupies `<*>`, so the fallback is certified there).
        let no_encoding_response = certified_http_request(
            &state,
            RequestBuilder::get("/no-encoding.html")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(no_encoding_response.status_code, 404);
        assert_eq!(no_encoding_response.body.as_ref(), "not found".as_bytes());
        assert!(lookup_header(&no_encoding_response, "IC-Certificate").is_some());
    }

    #[test]
    fn preserves_state_on_stable_roundtrip() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let system_context = mock_system_context();

        const INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>Index</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX_BODY]),
            ],
        );

        let state = upgrade(state, memory.clone());

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );
        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), INDEX_BODY);
    }

    #[test]
    fn supports_cache_control_via_headers() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY]),
                AssetBuilder::new("/cached.html", "text/html")
                    .with_header("Cache-Control", "max-age=604800")
                    .with_encoding("identity", vec![BODY]),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), BODY);
        assert!(
            lookup_header(&response, "Cache-Control").is_none(),
            "Unexpected Cache-Control header in response: {response:#?}",
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/cached.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), BODY);
        assert_eq!(
            lookup_header(&response, "Cache-Control"),
            Some("max-age=604800"),
            "No matching Cache-Control header in response: {response:#?}",
        );
    }

    #[test]
    fn supports_custom_http_headers() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
                AssetBuilder::new("/other.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("X-Content-Type-Options", "nosniff"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), BODY);
        assert!(
            lookup_header(&response, "Access-Control-Allow-Origin").is_some(),
            "Missing Access-Control-Allow-Origin header in response: {response:#?}",
        );
        assert!(
            lookup_header(&response, "Access-Control-Allow-Origin") == Some("*"),
            "Incorrect value for Access-Control-Allow-Origin header in response: {response:#?}",
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/other.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), BODY);
        assert!(
            lookup_header(&response, "X-Content-Type-Options").is_some(),
            "Missing X-Content-Type-Options header in response: {response:#?}",
        );
        assert!(
            lookup_header(&response, "X-Content-Type-Options") == Some("nosniff"),
            "Incorrect value for X-Content-Type-Options header in response: {response:#?}",
        );
    }
}

mod range_serving {
    use super::*;

    /// A plain GET (no Range) of a multi-chunk asset returns chunk 0 as a 206 — this
    /// is what drives the gateway's reassembly into a full 200.
    #[test]
    fn multichunk_plain_get_serves_206_first_chunk() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"first-chunk-bytes--";
        const C1: &[u8] = b"second-chunk";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C0);
        let total = C0.len() + C1.len();
        let cr = format!("bytes 0-{}/{}", C0.len() - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// A Range request whose start is a chunk boundary returns exactly that chunk.
    #[test]
    fn range_request_returns_containing_chunk() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        const C2: &[u8] = b"CCC";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1, C2]),
            ],
        );
        let total = C0.len() + C1.len() + C2.len();

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", C0.len()))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C1);
        let cr = format!("bytes {}-{}/{}", C0.len(), C0.len() + C1.len() - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// A Range start in the middle of a chunk snaps down to that chunk's boundary:
    /// the whole containing chunk is returned (sub-chunk slices can't be certified).
    #[test]
    fn range_request_mid_chunk_snaps_to_chunk_start() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        let total = C0.len() + C1.len();

        // Ask for a byte 2 into chunk 1; expect the whole of chunk 1 back.
        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", C0.len() + 2))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C1);
        let cr = format!("bytes {}-{}/{}", C0.len(), total - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// A range that spans multiple chunks returns only the chunk containing its
    /// start; the client (or gateway) fetches the rest with follow-up requests.
    #[test]
    fn range_spanning_chunks_returns_single_chunk() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        let total = C0.len() + C1.len();

        // Closed range covering the whole asset → still just chunk 0.
        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes=0-{}", total - 1))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C0);
        let cr = format!("bytes 0-{}/{}", C0.len() - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// An unsatisfiable range (start past the end) ignores the Range and serves the
    /// asset as a 206 chunk 0 — never a truncated 200.
    #[test]
    fn out_of_range_serves_full_asset_via_206() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        let total = C0.len() + C1.len();

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", total + 100))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C0);
        let cr = format!("bytes 0-{}/{}", C0.len() - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// A conditional request takes precedence over Range: a matching `If-None-Match`
    /// yields a 304 even when a `Range` header is present.
    #[test]
    fn conditional_request_with_range_returns_304() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );

        // First request: read the canister-managed etag off the 206.
        let first = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .build(),
        );
        let etag = lookup_header(&first, "etag")
            .expect("206 carries an etag")
            .to_string();

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("If-None-Match", &etag)
                .with_header("Range", "bytes=10-")
                .build(),
        );

        assert_eq!(resp.status_code, 304);
        assert!(resp.body.as_ref().is_empty());
    }

    /// A single-chunk asset ignores Range and serves the full body as a 200.
    #[test]
    fn single_chunk_asset_ignores_range() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const BODY: &[u8] = b"a small body that fits in one chunk";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/small.txt", "text/plain").with_encoding("identity", vec![BODY]),
            ],
        );

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/small.txt")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", "bytes=5-")
                .build(),
        );

        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body.as_ref(), BODY);
        assert_eq!(lookup_header(&resp, "content-range"), None);
    }

    /// Range serving works for a non-identity encoding: the 206 carries
    /// `content-encoding` and ranges over the *encoded* bytes.
    #[test]
    fn range_request_non_identity_encoding() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const G0: &[u8] = b"\x1f\x8b\x08\x00gzip-chunk-0";
        const G1: &[u8] = b"gzip-chunk-1";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/app.js", "text/javascript").with_encoding("gzip", vec![G0, G1]),
            ],
        );
        let total = G0.len() + G1.len();

        let resp = certified_http_request(
            &state,
            RequestBuilder::get("/app.js")
                .with_header("Accept-Encoding", "gzip")
                .with_header("Range", format!("bytes={}-", G0.len()))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), G1);
        assert_eq!(lookup_header(&resp, "content-encoding"), Some("gzip"));
        let cr = format!("bytes {}-{}/{}", G0.len(), total - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// After an upgrade, multi-chunk assets still serve 206s with correct
    /// `Content-Range` — proof the per-chunk cert data (`chunk_certs` + `content_len`)
    /// is persisted and `post_upgrade_rebuild` re-certifies the 206s content-free.
    #[test]
    fn range_serving_survives_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        let total = C0.len() + C1.len();

        let restored = upgrade(state, memory.clone());

        let resp = certified_http_request(
            &restored,
            RequestBuilder::get("/big.bin")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", C0.len()))
                .build(),
        );

        assert_eq!(resp.status_code, 206);
        assert_eq!(resp.body.as_ref(), C1);
        let cr = format!("bytes {}-{}/{}", C0.len(), total - 1, total);
        assert_eq!(lookup_header(&resp, "content-range"), Some(cr.as_str()));
    }

    /// Range forms the canister doesn't honour — a suffix range (`bytes=-N`), a
    /// multi-range list, and a syntactically broken spec — all parse to "no range"
    /// and serve the asset as a certified 206 chunk 0 (never a truncated 200), which
    /// the gateway reassembles into the full 200.
    #[test]
    fn unhonoured_range_forms_serve_certified_206_chunk_0() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/big.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        let total = C0.len() + C1.len();
        let cr = format!("bytes 0-{}/{}", C0.len() - 1, total);

        for range in ["bytes=-500", "bytes=0-1,5-6", "bytes=abc-", "kingdoms=0-"] {
            let resp = certified_http_request(
                &state,
                RequestBuilder::get("/big.bin")
                    .with_header("Accept-Encoding", "identity")
                    .with_header("Range", range)
                    .build(),
            );
            assert_eq!(resp.status_code, 206, "range {range:?}");
            assert_eq!(resp.body.as_ref(), C0, "range {range:?}");
            assert_eq!(
                lookup_header(&resp, "content-range"),
                Some(cr.as_str()),
                "range {range:?}"
            );
        }
    }

    /// Range/chunk behaviour follows the *selected* encoding, not the asset. A file
    /// stored as a 2-chunk identity plus a 1-chunk (compressed-below-threshold) gzip
    /// serves a 206 when identity is chosen but a plain 200 when gzip is chosen —
    /// both certified.
    #[test]
    fn range_follows_selected_encoding_chunk_count() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const I0: &[u8] = b"identity-chunk-0--";
        const I1: &[u8] = b"identity-chunk-1";
        const GZ: &[u8] = b"\x1f\x8b\x08\x00small-gzip";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/app.js", "text/javascript")
                    .with_encoding("identity", vec![I0, I1])
                    .with_encoding("gzip", vec![GZ]),
            ],
        );

        // gzip is single-chunk → Range ignored, full 200.
        let gz = certified_http_request(
            &state,
            RequestBuilder::get("/app.js")
                .with_header("Accept-Encoding", "gzip")
                .with_header("Range", "bytes=4-")
                .build(),
        );
        assert_eq!(gz.status_code, 200);
        assert_eq!(gz.body.as_ref(), GZ);
        assert_eq!(lookup_header(&gz, "content-encoding"), Some("gzip"));
        assert_eq!(lookup_header(&gz, "content-range"), None);

        // identity is two chunks → Range honoured, certified 206.
        let id = certified_http_request(
            &state,
            RequestBuilder::get("/app.js")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", I0.len()))
                .build(),
        );
        assert_eq!(id.status_code, 206);
        assert_eq!(id.body.as_ref(), I1);
        assert_eq!(lookup_header(&id, "content-encoding"), None);
        let total = I0.len() + I1.len();
        let cr = format!("bytes {}-{}/{}", I0.len(), total - 1, total);
        assert_eq!(lookup_header(&id, "content-range"), Some(cr.as_str()));
    }
}

mod assets {
    use super::*;

    #[test]
    fn supports_getting_and_setting_asset_headers() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
                AssetBuilder::new("/props.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("X-Content-Type-Options", "nosniff"),
            ],
        );

        // Headers are reported by `list`, so read them back from there rather than
        // through a dedicated per-asset query.
        let headers_of = |state: &State, key: &str| {
            state
                .get_asset_details(None)
                .into_iter()
                .find(|d| d.key == key)
                .expect("asset should exist")
                .headers
        };

        assert_eq!(
            headers_of(&state, "/contents.html"),
            vec![("Access-Control-Allow-Origin".to_string(), "*".to_string())],
        );
        assert_eq!(
            headers_of(&state, "/props.html"),
            vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
        );

        // A non-empty `headers` replaces the headers map.
        assert!(
            state
                .set_asset_headers(SetAssetHeadersArguments {
                    key: "/props.html".into(),
                    headers: vec![("new-header".into(), "value".into())],
                })
                .is_ok()
        );
        assert_eq!(
            headers_of(&state, "/props.html"),
            vec![("new-header".to_string(), "value".to_string())],
        );

        // An empty `headers` clears the headers map.
        assert!(
            state
                .set_asset_headers(SetAssetHeadersArguments {
                    key: "/props.html".into(),
                    headers: vec![],
                })
                .is_ok()
        );
        assert!(headers_of(&state, "/props.html").is_empty());
    }

    #[test]
    fn create_asset_fails_if_asset_exists() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const FILE_BODY: &[u8] = b"<!DOCTYPE html><html>file body</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![FILE_BODY]),
            ],
        );

        assert!(
            state
                .create_asset(CreateAssetArguments {
                    key: "/contents.html".to_string(),
                    content_type: "text/html".to_string(),
                    headers: vec![],
                })
                .unwrap_err()
                == "asset already exists"
        );
    }

    #[test]
    fn headers_cbor_deserialize_from_hashmap_to_btreemap() {
        // We want to make sure that deserializing from a HashMap to a BTreeMap works
        // so that frontend canister upgrades don't break
        for i in 0..100 {
            let old_headers: HashMap<String, String> = HashMap::from([
                // Order is not alphabetical on purpose here
                // to check that the BTreeMap orders them correctly
                ("c-name".into(), "c-value".into()),
                ("index".into(), i.to_string()),
                ("d-name".into(), "d-value".into()),
                ("b-name".into(), "b-value".into()),
                ("a-name".into(), "a-value".into()),
            ]);
            let mut serialized = Vec::new();
            ciborium::into_writer(&old_headers, &mut serialized).unwrap();
            let new_headers: BTreeMap<String, String> =
                ciborium::from_reader(&serialized[..]).unwrap();
            // Compare the order to check that the BTreeMap is deterministic
            assert_eq!(
                new_headers.into_iter().collect::<Vec<(String, String)>>(),
                vec![
                    ("a-name".into(), "a-value".into()),
                    ("b-name".into(), "b-value".into()),
                    ("c-name".into(), "c-value".into()),
                    ("d-name".into(), "d-value".into()),
                    ("index".into(), i.to_string()),
                ]
            );
        }
    }

    #[test]
    fn headers_candid_hashmap_btreemap_roundtrip() {
        for i in 0..100 {
            let old_headers: HashMap<String, String> = HashMap::from([
                ("a-name".into(), "a-value".into()),
                ("b-name".into(), "b-value".into()),
                ("c-name".into(), "c-value".into()),
                ("d-name".into(), "d-value".into()),
                ("index".into(), i.to_string()),
            ]);

            // Deserialize to BTreeMap
            let old_serialized = candid::encode_one(&old_headers).unwrap();
            let new_headers: BTreeMap<String, String> =
                candid::decode_one(&old_serialized).unwrap();
            assert_eq!(
                new_headers
                    .clone()
                    .into_iter()
                    .collect::<Vec<(String, String)>>(),
                vec![
                    ("a-name".into(), "a-value".into()),
                    ("b-name".into(), "b-value".into()),
                    ("c-name".into(), "c-value".into()),
                    ("d-name".into(), "d-value".into()),
                    ("index".into(), i.to_string()),
                ]
            );

            // Go back to HashMap
            let new_serialized = candid::encode_one(new_headers).unwrap();
            let old_deserialized: HashMap<String, String> =
                candid::decode_one(&new_serialized).unwrap();
            assert_eq!(
                old_deserialized, old_headers,
                "Old headers don't match, iteration: {i}",
            );
        }
    }
}

#[cfg(test)]
mod get_asset_details {
    use super::*;

    #[test]
    fn list_starts_from_beginning_when_no_cursor() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"content";

        // Create 10 assets
        let assets: Vec<_> = (0..10)
            .map(|i| {
                AssetBuilder::new(format!("/asset{i:02}.txt"), "text/plain")
                    .with_encoding("identity", vec![BODY])
            })
            .collect();

        create_assets(&mut state, &system_context, assets);

        // `None` lists from the beginning, ordered by key.
        let list = state.get_asset_details(None);
        assert_eq!(list.len(), 10);
        for i in 0..9 {
            assert!(list[i].key < list[i + 1].key);
        }
    }

    #[test]
    fn list_start_after_is_exclusive() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"content";

        // Create 20 assets
        let assets: Vec<_> = (0..20)
            .map(|i| {
                AssetBuilder::new(format!("/asset{i:02}.txt"), "text/plain")
                    .with_encoding("identity", vec![BODY])
            })
            .collect();

        create_assets(&mut state, &system_context, assets);

        // All 20 fit in a single page.
        let first_page = state.get_asset_details(None);
        assert_eq!(first_page.len(), 20);

        // Resume strictly after the 10th key. The cursor is exclusive, so this
        // returns the remaining 10 assets and never the cursor key itself.
        let cursor = first_page[9].key.clone();
        let second_page = state.get_asset_details(Some(cursor.clone()));
        assert_eq!(second_page.len(), 10);
        assert!(second_page.iter().all(|a| a.key > cursor));

        // Concatenating the first 10 with the resumed page reproduces the order.
        let mut combined: Vec<_> = first_page.iter().take(10).collect();
        combined.extend(second_page.iter());

        for i in 0..combined.len() - 1 {
            assert!(
                combined[i].key < combined[i + 1].key,
                "Keys not in order at index {}: {} >= {}",
                i,
                combined[i].key,
                combined[i + 1].key
            );
        }
    }

    #[test]
    fn list_pages_are_capped_at_page_size() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"content";

        // Create 150 assets
        let assets: Vec<_> = (0..150)
            .map(|i| {
                AssetBuilder::new(format!("/asset{i:03}.txt"), "text/plain")
                    .with_encoding("identity", vec![BODY])
            })
            .collect();

        create_assets(&mut state, &system_context, assets);

        // First page holds exactly PAGE_SIZE (100).
        let first_page = state.get_asset_details(None);
        assert_eq!(first_page.len(), 100);

        // Resuming after the 100th key yields the remaining 50.
        let second_page = state.get_asset_details(Some(first_page[99].key.clone()));
        assert_eq!(second_page.len(), 50);

        // Nothing remains after the last key.
        let third_page = state.get_asset_details(Some(second_page[49].key.clone()));
        assert!(third_page.is_empty());
    }

    #[test]
    fn list_returns_empty_for_no_assets() {
        let state = State::default();
        assert!(state.get_asset_details(None).is_empty());
    }
}

#[cfg(test)]
mod set_asset_content_sha256_trust {
    use super::*;

    // The canister no longer recomputes the content hash on commit — it trusts
    // the client-supplied `sha256` / `chunk_sha256` and certifies them directly.
    // (The HTTP gateway re-verifies the body hash end-to-end, so a wrong hash
    // only makes the asset unservable; it can never serve forged content.) These
    // tests pin that trust behaviour and the shape validation that remains.

    /// Creates `/test.txt` and stages `chunks` under a fresh session, returning
    /// the chunk ids the canister assigned (0-based, since staging starts empty).
    fn create_and_stage(
        state: &mut State,
        system_context: &SystemContext,
        chunks: Vec<ByteBuf>,
    ) -> Vec<u64> {
        state
            .create_asset(CreateAssetArguments {
                key: "/test.txt".to_string(),
                content_type: "text/plain".to_string(),
                headers: vec![],
            })
            .unwrap();
        let session_id = start_session(state, system_context);
        let chunk_ids: Vec<u64> = (0..chunks.len() as u64).collect();
        state
            .upload_chunks(UploadChunksArguments { session_id, chunks }, system_context)
            .unwrap();
        chunk_ids
    }

    /// The identity encoding's stored sha256, as the details query reports it.
    fn stored_sha256(state: &State) -> Vec<u8> {
        state
            .get_asset_details(None)
            .iter()
            .find(|a| a.key == "/test.txt")
            .and_then(|a| {
                a.encodings
                    .iter()
                    .find(|e| e.encoding == Encoding::Identity)
            })
            .expect("identity encoding should be listed")
            .sha256
            .to_vec()
    }

    #[test]
    fn stores_provided_sha256_verbatim() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const CONTENT: &[u8] = b"Hello, World!";
        let hash = sha2::Sha256::digest(CONTENT);
        let chunk_ids = create_and_stage(&mut state, &system_context, vec![ByteBuf::from(CONTENT)]);

        state
            .set_asset_content(SetAssetContentArguments {
                key: "/test.txt".to_string(),
                encoding: Encoding::Identity,
                chunk_ids,
                sha256: ByteBuf::from(hash.as_slice()),
                chunk_sha256: vec![ByteBuf::from(hash.as_slice())],
            })
            .unwrap();

        assert_eq!(stored_sha256(&state), hash.as_slice());
    }

    #[test]
    fn trusts_sha256_without_recomputing() {
        // A hash that does NOT match the content is accepted and stored as-is:
        // the canister does no verification (the gateway does, end-to-end).
        let mut state = State::default();
        let system_context = mock_system_context();
        const CONTENT: &[u8] = b"Hello, World!";
        let wrong = sha2::Sha256::digest(b"Different content");
        let chunk_ids = create_and_stage(&mut state, &system_context, vec![ByteBuf::from(CONTENT)]);

        let result = state.set_asset_content(SetAssetContentArguments {
            key: "/test.txt".to_string(),
            encoding: Encoding::Identity,
            chunk_ids,
            sha256: ByteBuf::from(wrong.as_slice()),
            chunk_sha256: vec![ByteBuf::from(wrong.as_slice())],
        });

        assert!(result.is_ok(), "a wrong hash is trusted, not rejected");
        assert_eq!(stored_sha256(&state), wrong.as_slice());
    }

    #[test]
    fn multi_chunk_stores_provided_hashes() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const CHUNK_1: &[u8] = b"Hello, ";
        const CHUNK_2: &[u8] = b"World!";
        let mut hasher = sha2::Sha256::new();
        hasher.update(CHUNK_1);
        hasher.update(CHUNK_2);
        let full = hasher.finalize();
        let chunk_ids = create_and_stage(
            &mut state,
            &system_context,
            vec![ByteBuf::from(CHUNK_1), ByteBuf::from(CHUNK_2)],
        );

        let result = state.set_asset_content(SetAssetContentArguments {
            key: "/test.txt".to_string(),
            encoding: Encoding::Identity,
            chunk_ids,
            sha256: ByteBuf::from(full.as_slice()),
            chunk_sha256: vec![
                ByteBuf::from(sha2::Sha256::digest(CHUNK_1).as_slice()),
                ByteBuf::from(sha2::Sha256::digest(CHUNK_2).as_slice()),
            ],
        });

        assert!(result.is_ok());
        assert_eq!(stored_sha256(&state), full.as_slice());
    }

    #[test]
    fn rejects_chunk_sha256_length_mismatch() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const CHUNK_1: &[u8] = b"Hello, ";
        const CHUNK_2: &[u8] = b"World!";
        let chunk_ids = create_and_stage(
            &mut state,
            &system_context,
            vec![ByteBuf::from(CHUNK_1), ByteBuf::from(CHUNK_2)],
        );

        // Two chunks, but only one per-chunk hash supplied.
        let result = state.set_asset_content(SetAssetContentArguments {
            key: "/test.txt".to_string(),
            encoding: Encoding::Identity,
            chunk_ids,
            sha256: ByteBuf::from(vec![0u8; 32]),
            chunk_sha256: vec![ByteBuf::from(sha2::Sha256::digest(CHUNK_1).as_slice())],
        });

        assert_eq!(
            result.unwrap_err(),
            "chunk_sha256 length must match chunk_ids"
        );
    }
}

#[cfg(test)]
mod certification {
    use super::*;

    #[test]
    fn proper_header_structure() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        const UPDATED_BODY: &[u8] = b"<!DOCTYPE html><html>lots of content!</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .with_certificate_version(2)
                .build(),
        );

        let cert_header =
            lookup_header(&response, "ic-certificate").expect("ic-certificate header missing");

        assert!(
            cert_header.contains("version=2"),
            "cert is missing version indicator or has wrong version",
        );
        assert!(cert_header.contains("certificate=:"), "cert is missing",);
        assert!(cert_header.contains("tree=:"), "tree is missing",);
        assert!(!cert_header.contains("tree=::"), "tree is empty",);
        assert!(cert_header.contains("expr_path=:"), "expr_path is missing",);
        assert!(!cert_header.contains("expr_path=::"), "expr_path is empty",);

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![UPDATED_BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .with_certificate_version(2)
                .build(),
        );

        assert!(lookup_header(&response, "ic-certificate").is_some());
    }

    #[test]
    fn etag() {
        // The canister owns the `ETag`: it emits a certified `"<hex sha256>"`,
        // and a custom `etag` smuggled into the asset headers is stripped (it
        // does not appear on the wire) rather than served.
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        let expected_etag = format!("\"{}\"", hex::encode(sha2::Sha256::digest(BODY)));

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("etag", "my-etag"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );
        assert_eq!(response.status_code, 200);
        assert_eq!(
            lookup_header(&response, "etag").expect("etag header missing"),
            expected_etag,
            "canister must serve its content-hash etag, not the custom one"
        );
    }

    #[test]
    fn conditional_request_serves_certified_304() {
        // A request whose `If-None-Match` carries the asset's current etag gets a
        // certified 304 with an empty body; `certified_http_request` verifies the
        // certificate, so this also proves the 304 is cryptographically valid (as
        // a real HTTP gateway would require).
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        let etag = format!("\"{}\"", hex::encode(sha2::Sha256::digest(BODY)));

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY]),
            ],
        );

        // Matching etag -> certified 304, empty body, no streaming.
        let not_modified = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "identity")
                .with_header("If-None-Match", &etag)
                .build(),
        );
        assert_eq!(not_modified.status_code, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(lookup_header(&not_modified, "etag").unwrap(), etag);

        // A stale etag still serves the full, certified 200.
        let modified = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "identity")
                .with_header(
                    "If-None-Match",
                    "\"0000000000000000000000000000000000000000000000000000000000000000\"",
                )
                .build(),
        );
        assert_eq!(modified.status_code, 200);
        assert_eq!(modified.body.as_ref(), BODY);
    }

    #[test]
    fn conditional_request_to_exact_alias_serves_certified_304() {
        // Regression: a 200-rewrite alias (`/` → `/index.html`) must certify the
        // 304 at the *alias* location, not only at the target asset's own path. A
        // normal browser refresh of `/` sends `If-None-Match`, so the alias serves
        // a 304; before the fix that 304 was uncertified and failed response
        // verification (a direct `/index.html` hit was fine, masking the bug).
        // Requesting the alias path through `certified_http_request` reproduces the
        // browser path and asserts the 304 is cryptographically valid.
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        let etag = format!("\"{}\"", hex::encode(sha2::Sha256::digest(BODY)));

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![BODY]),
            ],
        );
        set_exact_rewrite_rule(&mut state, "/", "/index.html");

        // Matching etag against the alias path -> certified 304, empty body.
        let not_modified = certified_http_request(
            &state,
            RequestBuilder::get("/")
                .with_header("Accept-Encoding", "identity")
                .with_header("If-None-Match", &etag)
                .build(),
        );
        assert_eq!(not_modified.status_code, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(lookup_header(&not_modified, "etag").unwrap(), etag);

        // A first visit (no `If-None-Match`) still serves the full certified 200.
        let full = certified_http_request(
            &state,
            RequestBuilder::get("/")
                .with_header("Accept-Encoding", "identity")
                .build(),
        );
        assert_eq!(full.status_code, 200);
        assert_eq!(full.body.as_ref(), BODY);
    }

    #[test]
    fn conditional_request_to_subtree_alias_serves_certified_304() {
        // The 304 certification must also hold for a subtree (SPA) fallback alias,
        // whose leaves live at a `<*>` tree location rather than an exact `<$>` one.
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        let etag = format!("\"{}\"", hex::encode(sha2::Sha256::digest(BODY)));

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![BODY]),
            ],
        );
        set_root_spa_rule(&mut state, "/index.html");

        // A deep client route with no asset falls through to the SPA alias; a
        // matching `If-None-Match` there must serve a certified 304.
        let not_modified = certified_http_request(
            &state,
            RequestBuilder::get("/deep/client/route")
                .with_header("Accept-Encoding", "identity")
                .with_header("If-None-Match", &etag)
                .build(),
        );
        assert_eq!(not_modified.status_code, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(lookup_header(&not_modified, "etag").unwrap(), etag);
    }

    #[test]
    fn ic_certificate_expression_present_for_new_assets() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert!(
            lookup_header(&response, "ic-certificateexpression").is_some(),
            "Missing ic-certifiedexpression header in response: {response:#?}",
        );
        assert_eq!(
            lookup_header(&response, "ic-certificateexpression").unwrap(),
            r#"default_certification(ValidationArgs{certification: Certification{no_request_certification: Empty{}, response_certification: ResponseCertification{certified_response_headers: ResponseHeaderList{headers: ["content-type", "Access-Control-Allow-Origin", "etag"]}}}})"#,
            "Missing ic-certifiedexpression header in response: {response:#?}",
        );
    }

    #[test]
    fn ic_certificate_expression_gets_updated_on_asset_headers_update() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("gzip", vec![BODY])
                    .with_header("Access-Control-Allow-Origin", "*"),
            ],
        );

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .with_certificate_version(2)
                .build(),
        );

        assert!(
            lookup_header(&response, "ic-certificateexpression").is_some(),
            "Missing ic-certificateexpression header in response: {response:#?}",
        );
        assert_eq!(
            lookup_header(&response, "ic-certificateexpression").unwrap(),
            r#"default_certification(ValidationArgs{certification: Certification{no_request_certification: Empty{}, response_certification: ResponseCertification{certified_response_headers: ResponseHeaderList{headers: ["content-type", "content-encoding", "Access-Control-Allow-Origin", "etag"]}}}})"#,
            "Missing ic-certificateexpression header in response: {response:#?}",
        );

        state
            .set_asset_headers(SetAssetHeadersArguments {
                key: "/contents.html".into(),
                headers: vec![("custom-header".into(), "value".into())],
            })
            .unwrap();
        // Applied outside an `execute_operations` call, so publish by hand.
        state.publish();
        let response = certified_http_request(
            &state,
            RequestBuilder::get("/contents.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .with_certificate_version(2)
                .build(),
        );
        assert!(
            lookup_header(&response, "ic-certificateexpression").is_some(),
            "Missing ic-certificateexpression header in response: {response:#?}",
        );
        assert_eq!(
            lookup_header(&response, "ic-certificateexpression").unwrap(),
            r#"default_certification(ValidationArgs{certification: Certification{no_request_certification: Empty{}, response_certification: ResponseCertification{certified_response_headers: ResponseHeaderList{headers: ["content-type", "content-encoding", "custom-header", "etag"]}}}})"#,
            "Missing ic-certifiedexpression header in response: {response:#?}",
        );
    }
}

mod redirect_rules {
    use super::*;
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};

    fn commit(state: &mut State, ops: Vec<Operation>) -> Result<(), String> {
        let system_context = mock_system_context();
        let session_id = start_session(state, &system_context);
        run_computation_until_completion(|progress| {
            state.execute_operations(
                &ExecuteOperationsArguments {
                    session_id,
                    operations: ops.clone(),
                    is_final: true,
                },
                progress,
                &system_context,
            )
        })
        .map(|_| ())
    }

    fn sample_rules() -> Vec<RedirectRule> {
        vec![
            RedirectRule {
                from: RulePattern::Exact("/old".into()),
                to: "/new".into(),
                status: 301,
                headers: vec![],
            },
            RedirectRule {
                from: RulePattern::Subtree("/legacy/".into()),
                to: "/home".into(),
                status: 308,
                headers: vec![("X-Reason".into(), "moved".into())],
            },
        ]
    }

    #[test]
    fn commit_set_redirect_rules_round_trips_through_get() {
        let mut state = State::default();
        let rules = sample_rules();

        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: rules.clone(),
            })],
        )
        .unwrap();

        assert_eq!(state.get_redirect_rules(0), rules);
    }

    #[test]
    fn get_redirect_rules_paginates_by_index() {
        // Paging is a pure read over the rule vec, so populate it directly
        // rather than committing (and certifying) 200+ rules — the write path
        // and certification are exercised by the round-trip tests. Each rule's
        // `to` encodes its index so we can assert order and offset.
        let mut state = State::default();
        let total = crate::state::PAGE_SIZE * 2 + 37; // two full pages + a partial third
        state.set_redirect_rules(
            (0..total)
                .map(|i| RedirectRule {
                    from: RulePattern::Exact(format!("/from-{i}")),
                    to: format!("/to-{i}"),
                    status: 301,
                    headers: vec![],
                })
                .collect(),
        );

        // A page is capped at PAGE_SIZE and begins exactly at the cursor.
        let first = state.get_redirect_rules(0);
        assert_eq!(first.len(), crate::state::PAGE_SIZE);
        assert_eq!(first[0].to, "/to-0");

        // The page at an offset begins at that index.
        let mid = state.get_redirect_rules(crate::state::PAGE_SIZE as u64);
        assert_eq!(mid[0].to, format!("/to-{}", crate::state::PAGE_SIZE));

        // The final page is the short remainder; a cursor at or past the end is
        // empty, terminating a caller's walk.
        let last = state.get_redirect_rules((crate::state::PAGE_SIZE * 2) as u64);
        assert_eq!(last.len(), 37);
        assert!(state.get_redirect_rules(total as u64).is_empty());
        assert!(state.get_redirect_rules(total as u64 + 1000).is_empty());

        // Walking the cursor reassembles the full list in order.
        let mut collected = Vec::new();
        let mut start = 0u64;
        loop {
            let page = state.get_redirect_rules(start);
            if page.is_empty() {
                break;
            }
            start += page.len() as u64;
            collected.extend(page);
        }
        assert_eq!(collected.len(), total);
        assert!(
            collected
                .iter()
                .enumerate()
                .all(|(i, r)| r.to == format!("/to-{i}"))
        );
    }

    #[test]
    fn invalid_rule_fails_op_without_mutating_state() {
        let mut state = State::default();
        // Seed an initial valid set so we can confirm it is preserved.
        let initial = vec![RedirectRule {
            from: RulePattern::Exact("/seed".into()),
            to: "/dest".into(),
            status: 301,
            headers: vec![],
        }];
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: initial.clone(),
            })],
        )
        .unwrap();

        // One valid + one invalid (status 418) — the whole op must fail.
        let mixed = vec![
            RedirectRule {
                from: RulePattern::Exact("/a".into()),
                to: "/b".into(),
                status: 301,
                headers: vec![],
            },
            RedirectRule {
                from: RulePattern::Exact("/c".into()),
                to: "/d".into(),
                status: 418,
                headers: vec![],
            },
        ];
        let err = commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: mixed,
            })],
        )
        .unwrap_err();
        assert!(err.contains("unsupported status code"), "got: {err}");

        assert_eq!(
            state.get_redirect_rules(0),
            initial,
            "rules must be unchanged after a failed SetRedirectRules"
        );
    }

    #[test]
    fn rules_persist_through_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let rules = sample_rules();

        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: rules.clone(),
            })],
        )
        .unwrap();

        let state = upgrade(state, memory.clone());

        assert_eq!(state.get_redirect_rules(0), rules);
    }

    #[test]
    fn empty_rules_replace_existing() {
        let mut state = State::default();

        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: sample_rules(),
            })],
        )
        .unwrap();
        assert!(!state.get_redirect_rules(0).is_empty());

        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![],
            })],
        )
        .unwrap();
        assert!(state.get_redirect_rules(0).is_empty());
    }

    #[test]
    fn exact_3xx_rule_serves_redirect_with_certificate() {
        let mut state = State::default();
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/old".into()),
                    to: "/new".into(),
                    status: 301,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        let response = certified_http_request(&state, RequestBuilder::get("/old").build());
        assert_eq!(response.status_code, 301);
        assert_eq!(lookup_header(&response, "Location"), Some("/new"));
    }

    #[test]
    fn subtree_3xx_rule_fires_for_descendants_and_verifies() {
        let mut state = State::default();
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Subtree("/legacy/".into()),
                    to: "/home".into(),
                    status: 308,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        let response =
            certified_http_request(&state, RequestBuilder::get("/legacy/anything/here").build());
        assert_eq!(response.status_code, 308);
        assert_eq!(lookup_header(&response, "Location"), Some("/home"));
    }

    #[test]
    fn first_match_wins_across_multiple_3xx_rules() {
        let mut state = State::default();
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![
                    RedirectRule {
                        from: RulePattern::Exact("/dup".into()),
                        to: "/first".into(),
                        status: 301,
                        headers: vec![],
                    },
                    RedirectRule {
                        from: RulePattern::Exact("/dup".into()),
                        to: "/second".into(),
                        status: 302,
                        headers: vec![],
                    },
                ],
            })],
        )
        .unwrap();

        let response = certified_http_request(&state, RequestBuilder::get("/dup").build());
        assert_eq!(response.status_code, 301);
        assert_eq!(lookup_header(&response, "Location"), Some("/first"));
    }

    #[test]
    fn rules_survive_post_upgrade_and_witnesses_still_validate() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: sample_rules(),
            })],
        )
        .unwrap();
        // Sanity: rules fire pre-upgrade.
        let pre = certified_http_request(&state, RequestBuilder::get("/legacy/anything").build());
        assert_eq!(pre.status_code, 308);

        let state = upgrade(state, memory.clone());

        let post = certified_http_request(&state, RequestBuilder::get("/legacy/anything").build());
        assert_eq!(post.status_code, 308);
        assert_eq!(lookup_header(&post, "Location"), Some("/home"));
    }

    #[test]
    fn status_200_target_coupling() {
        // Install rule before the target exists → rule is inert.
        let mut state = State::default();
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/foo".into()),
                    to: "/foo.html".into(),
                    status: 200,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();
        let inert = state.http_request(RequestBuilder::get("/foo").build(), &[], TEST_NOW);
        assert_eq!(inert.status_code, 404);

        // Add the asset → rule fires.
        const BODY_V1: &[u8] = b"<!DOCTYPE html><html>v1</html>";
        create_assets(
            &mut state,
            &mock_system_context(),
            vec![
                AssetBuilder::new("/foo.html", "text/html")
                    .with_encoding("identity", vec![BODY_V1]),
            ],
        );
        let v1 = certified_http_request(&state, RequestBuilder::get("/foo").build());
        assert_eq!(v1.status_code, 200);
        assert_eq!(v1.body.as_ref(), BODY_V1);

        // Modify the asset → rule still fires with the new content.
        const BODY_V2: &[u8] = b"<!DOCTYPE html><html>v2 different</html>";
        create_assets(
            &mut state,
            &mock_system_context(),
            vec![
                AssetBuilder::new("/foo.html", "text/html")
                    .with_encoding("identity", vec![BODY_V2]),
            ],
        );
        let v2 = certified_http_request(&state, RequestBuilder::get("/foo").build());
        assert_eq!(v2.body.as_ref(), BODY_V2);

        // Delete the target → rule goes inert again.
        delete_asset_via_batch(&mut state, "/foo.html");
        let after_delete = state.http_request(RequestBuilder::get("/foo").build(), &[], TEST_NOW);
        assert_eq!(after_delete.status_code, 404);
    }

    fn delete_asset_via_batch(state: &mut State, key: &str) {
        commit(
            state,
            vec![Operation::DeleteAsset(DeleteAssetArguments {
                key: key.to_string(),
            })],
        )
        .unwrap();
    }

    #[test]
    fn asset_shadows_exact_rule_at_same_path() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const RULE_TARGET: &[u8] = b"rule-target";
        const SOURCE_ASSET: &[u8] = b"source-asset";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/bar.html", "text/html")
                    .with_encoding("identity", vec![RULE_TARGET]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/foo".into()),
                    to: "/bar.html".into(),
                    status: 200,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        // Without an asset at /foo, the rule fires.
        let via_rule = certified_http_request(&state, RequestBuilder::get("/foo").build());
        assert_eq!(via_rule.body.as_ref(), RULE_TARGET);

        // Upload an asset at /foo → asset wins.
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/foo", "text/html")
                    .with_encoding("identity", vec![SOURCE_ASSET]),
            ],
        );
        let via_asset = certified_http_request(&state, RequestBuilder::get("/foo").build());
        assert_eq!(via_asset.body.as_ref(), SOURCE_ASSET);

        // Delete the source asset → rule reappears.
        delete_asset_via_batch(&mut state, "/foo");
        let back_to_rule = certified_http_request(&state, RequestBuilder::get("/foo").build());
        assert_eq!(back_to_rule.body.as_ref(), RULE_TARGET);
    }

    #[test]
    fn custom_404_page_serves_target_with_4xx_status() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const PAGE_BODY: &[u8] =
            b"<!DOCTYPE html><html><body>This page is not found.</body></html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/404.html", "text/html")
                    .with_encoding("identity", vec![PAGE_BODY]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Subtree("/legacy/".into()),
                    to: "/404.html".into(),
                    status: 404,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        let response =
            certified_http_request(&state, RequestBuilder::get("/legacy/anything").build());
        assert_eq!(response.status_code, 404);
        assert_eq!(response.body.as_ref(), PAGE_BODY);
        // The target's content-type carries over verbatim.
        assert_eq!(lookup_header(&response, "Content-Type"), Some("text/html"));
    }

    #[test]
    fn custom_410_page_serves_target_with_4xx_status() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const PAGE_BODY: &[u8] =
            b"<!DOCTYPE html><html><body>The content here has been removed.</body></html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/410.html", "text/html")
                    .with_encoding("identity", vec![PAGE_BODY]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/retired".into()),
                    to: "/410.html".into(),
                    status: 410,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        let response = certified_http_request(&state, RequestBuilder::get("/retired").build());
        assert_eq!(response.status_code, 410);
        assert_eq!(response.body.as_ref(), PAGE_BODY);
    }

    #[test]
    fn validate_rejects_4xx_with_empty_target() {
        // `_redirects` always supplies a target — the canister rejects 4xx
        // rules without one (the catch-all 404 covers the empty case).
        let mut state = State::default();
        let err = commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/missing".into()),
                    to: String::new(),
                    status: 404,
                    headers: vec![],
                }],
            })],
        )
        .unwrap_err();
        assert!(err.contains("must be an absolute asset path"), "got: {err}");
    }

    #[test]
    fn no_rules_falls_through_to_builtin_404() {
        // No `_redirects` rules at all: missing paths return the canister's
        // built-in *certified* 404 ("not found" body). With no rule occupying
        // the `<*>` slot, `on_redirect_rules_change` certifies the fallback
        // there, so the response verifies (via `certified_http_request`).
        let mut state = State::default();
        let system_context = mock_system_context();
        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![BODY]),
            ],
        );

        let response = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(response.status_code, 404);
        assert_eq!(response.body.as_ref(), b"not found");
    }

    #[test]
    fn builtin_404_yields_to_root_rule_then_returns_when_removed() {
        // The built-in 404 and a root `/*` rule are mutually exclusive
        // occupants of `<*>`. Adding a root rule must hand the slot to the
        // rule; removing it must restore the *certified* built-in 404. Both
        // directions verify, which guards the rebuild ordering in
        // `on_redirect_rules_change`.
        let mut state = State::default();
        let system_context = mock_system_context();
        const INDEX: &[u8] = b"<!DOCTYPE html><html>spa</html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX]),
            ],
        );

        // No rule → certified built-in 404 on a missing path.
        let before = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(before.status_code, 404);
        assert_eq!(before.body.as_ref(), b"not found");

        // Root `/*` 200 rule takes over `<*>` → the missing path serves the SPA
        // index (certified), not the built-in 404.
        set_root_spa_rule(&mut state, "/index.html");
        let via_rule = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(via_rule.status_code, 200);
        assert_eq!(via_rule.body.as_ref(), INDEX);

        // Remove all rules → the certified built-in 404 returns.
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![],
            })],
        )
        .unwrap();
        let after = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(after.status_code, 404);
        assert_eq!(after.body.as_ref(), b"not found");
    }

    #[test]
    fn rule_4xx_with_missing_target_stays_inert() {
        // Matches the 200 behavior: pointing `to` at an asset that doesn't
        // exist yet leaves the rule inert until the asset shows up.
        let mut state = State::default();
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/missing".into()),
                    to: "/404.html".into(),
                    status: 404,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();
        // Target doesn't exist → rule inert → built-in fall-through 404.
        let inert = state.http_request(RequestBuilder::get("/missing").build(), &[], TEST_NOW);
        assert_eq!(inert.status_code, 404);
        // The body is the built-in "not found", not the (missing) /404.html.
        assert_eq!(inert.body.as_ref(), b"not found");

        // Now create the target — the rule starts firing.
        const PAGE: &[u8] = b"<html>Custom 404</html>";
        create_assets(
            &mut state,
            &mock_system_context(),
            vec![AssetBuilder::new("/404.html", "text/html").with_encoding("identity", vec![PAGE])],
        );
        let response = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(response.status_code, 404);
        assert_eq!(response.body.as_ref(), PAGE);
    }

    #[test]
    fn rejects_4xx_rule_to_existing_multichunk_target() {
        // A 404/410 custom error page is served as a single inline body, so a
        // multi-chunk target can't carry it. Setting such a rule when the target
        // already exists and is multi-chunk must fail the whole op (which traps
        // at the canister boundary).
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/404.html", "text/html")
                    .with_encoding("identity", vec![b"chunk-zero", b"chunk-one!"]),
            ],
        );
        for status in [404u16, 410] {
            let err = commit(
                &mut state,
                vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                    rules: vec![RedirectRule {
                        from: RulePattern::Exact("/missing".into()),
                        to: "/404.html".into(),
                        status,
                        headers: vec![],
                    }],
                })],
            )
            .unwrap_err();
            assert!(err.contains("multi-chunk asset"), "status {status}: {err}");
        }
    }

    #[test]
    fn allows_200_rule_to_existing_multichunk_target() {
        // The 4xx guard must not reject a 200 rewrite to a multi-chunk asset —
        // that path is served as N×206 and is fully supported.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/large.bin", "application/octet-stream")
                    .with_encoding("identity", vec![b"chunk-zero", b"chunk-one!"]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/landing".into()),
                    to: "/large.bin".into(),
                    status: 200,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();
    }

    #[test]
    fn alias_200_to_multichunk_target_serves_certified_206() {
        // Unit-level coverage of the 200-rewrite → multi-chunk path (otherwise
        // only exercised by the e2e suite): both a plain GET (chunk 0) and a
        // Range request must return a *certified* 206 at the alias location.
        let mut state = State::default();
        let ctx = mock_system_context();
        const C0: &[u8] = b"AAAAAAAAAA";
        const C1: &[u8] = b"BBBBBBB";
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/large.bin", "application/octet-stream")
                    .with_encoding("identity", vec![C0, C1]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/landing".into()),
                    to: "/large.bin".into(),
                    status: 200,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        let plain = certified_http_request(
            &state,
            RequestBuilder::get("/landing")
                .with_header("Accept-Encoding", "identity")
                .build(),
        );
        assert_eq!(plain.status_code, 206);
        assert_eq!(plain.body.as_ref(), C0);

        let ranged = certified_http_request(
            &state,
            RequestBuilder::get("/landing")
                .with_header("Accept-Encoding", "identity")
                .with_header("Range", format!("bytes={}-", C0.len()))
                .build(),
        );
        assert_eq!(ranged.status_code, 206);
        assert_eq!(ranged.body.as_ref(), C1);

        // A conditional request short-circuits the 206 path: a matching
        // `If-None-Match` (the whole-content ETag the 206 carries) must serve a
        // certified 304 at the alias location, exactly as for a single-chunk
        // target. The 304 leaf is certified with the non-range expression, so its
        // certification is independent of chunk count.
        let etag = lookup_header(&plain, "etag").unwrap().to_string();
        let not_modified = certified_http_request(
            &state,
            RequestBuilder::get("/landing")
                .with_header("Accept-Encoding", "identity")
                .with_header("If-None-Match", &etag)
                .build(),
        );
        assert_eq!(not_modified.status_code, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(lookup_header(&not_modified, "etag").unwrap(), etag);
    }

    #[test]
    fn alias_4xx_to_multichunk_target_degrades_to_certified_builtin_404() {
        // Defense in depth: even if a 4xx rule pointing at a multi-chunk target
        // slips past the op guard (e.g. the target grew multi-chunk after the
        // rule was set), the rule must go inert rather than emit an
        // unverifiable response. `build_alias_rule_entry` skips multi-chunk
        // encodings for non-200 status, so the path falls through to the
        // built-in certified 404.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/404.html", "text/html")
                    .with_encoding("identity", vec![b"chunk-zero", b"chunk-one!"]),
            ],
        );
        // Install the rule directly via state (bypassing the op guard) to model
        // the "target grew multi-chunk later" ordering.
        state.set_redirect_rules(vec![RedirectRule {
            from: RulePattern::Subtree("/legacy/".into()),
            to: "/404.html".into(),
            status: 404,
            headers: vec![],
        }]);

        let resp = certified_http_request(&state, RequestBuilder::get("/legacy/x").build());
        assert_eq!(resp.status_code, 404);
        assert_eq!(resp.body.as_ref(), b"not found");
    }

    #[test]
    fn custom_4xx_target_updates_refresh_the_rule() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const V1: &[u8] = b"<html>404 v1</html>";
        const V2: &[u8] = b"<html>404 v2 redesigned</html>";
        create_assets(
            &mut state,
            &system_context,
            vec![AssetBuilder::new("/404.html", "text/html").with_encoding("identity", vec![V1])],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Subtree("/old/".into()),
                    to: "/404.html".into(),
                    status: 404,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();
        let v1 = certified_http_request(&state, RequestBuilder::get("/old/x").build());
        assert_eq!(v1.body.as_ref(), V1);
        assert_eq!(v1.status_code, 404);

        // Update the target page — the rule keeps firing with the new content.
        create_assets(
            &mut state,
            &system_context,
            vec![AssetBuilder::new("/404.html", "text/html").with_encoding("identity", vec![V2])],
        );
        let v2 = certified_http_request(&state, RequestBuilder::get("/old/x").build());
        assert_eq!(v2.body.as_ref(), V2);
        assert_eq!(v2.status_code, 404);
    }

    #[test]
    fn validate_rejects_4xx_relative_target() {
        let mut state = State::default();
        let err = commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/missing".into()),
                    to: "404.html".into(), // missing leading '/'
                    status: 404,
                    headers: vec![],
                }],
            })],
        )
        .unwrap_err();
        assert!(err.contains("must be an absolute asset path"), "got: {err}");
    }

    #[test]
    fn subtree_200_rule_fires_for_unshadowed_children() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>index</html>";
        const REAL_BODY: &[u8] = b"<!DOCTYPE html><html>real</html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX_BODY]),
                AssetBuilder::new("/real-page", "text/html")
                    .with_encoding("identity", vec![REAL_BODY]),
            ],
        );
        commit(
            &mut state,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Subtree("/".into()),
                    to: "/index.html".into(),
                    status: 200,
                    headers: vec![],
                }],
            })],
        )
        .unwrap();

        // Real asset still wins for its own path.
        let real = certified_http_request(&state, RequestBuilder::get("/real-page").build());
        assert_eq!(real.body.as_ref(), REAL_BODY);

        // Unshadowed path falls back to the rule → /index.html content.
        let fallback = certified_http_request(&state, RequestBuilder::get("/anything").build());
        assert_eq!(fallback.body.as_ref(), INDEX_BODY);
    }

    #[test]
    fn serve_fallback_via_rule() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const INDEX_BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        const OTHER_BODY: &[u8] = b"<!DOCTYPE html><html>other content</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX_BODY]),
                AssetBuilder::new("/deep/nested/folder/index.html", "text/html")
                    .with_encoding("identity", vec![OTHER_BODY]),
                AssetBuilder::new("/deep/nested/folder/a_file.html", "text/html")
                    .with_encoding("identity", vec![OTHER_BODY]),
                AssetBuilder::new("/deep/nested/sibling/another_file.html", "text/html")
                    .with_encoding("identity", vec![OTHER_BODY]),
                AssetBuilder::new("/deep/nested/sibling/a_file.html", "text/html")
                    .with_encoding("identity", vec![OTHER_BODY]),
            ],
        );

        // SPA-style catch-all: a single root subtree rule replaces what used to
        // be the built-in `FALLBACK_FILE` mechanism.
        set_root_spa_rule(&mut state, "/index.html");

        let identity_response = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        let certificate_header = lookup_header(&identity_response, "IC-Certificate").unwrap();

        assert_eq!(identity_response.status_code, 200);
        assert_eq!(identity_response.body.as_ref(), INDEX_BODY);
        assert!(
            certificate_header.contains("expr_path=:2dn3g2lodHRwX2V4cHJqaW5kZXguaHRtbGM8JD4=:")
        );

        let fallback_response = certified_http_request(
            &state,
            RequestBuilder::get("/nonexistent")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        let certificate_header = lookup_header(&fallback_response, "IC-Certificate").unwrap();
        assert_eq!(fallback_response.status_code, 200);
        assert_eq!(fallback_response.body.as_ref(), INDEX_BODY);
        // The rule lives at the root `<*>`, matching the previous built-in
        // fallback's expr_path.
        assert!(certificate_header.contains("expr_path=:2dn3gmlodHRwX2V4cHJjPCo+:"));

        let valid_response = certified_http_request(
            &state,
            RequestBuilder::get("/deep/nested/folder/a_file.html")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(valid_response.status_code, 200);
        assert_eq!(valid_response.body.as_ref(), OTHER_BODY);

        let fallback_response = certified_http_request(
            &state,
            RequestBuilder::get("/deep/nested/folder/nonexistent")
                .with_header("Accept-Encoding", "identity")
                .with_certificate_version(2)
                .build(),
        );
        assert_eq!(fallback_response.status_code, 200);
        assert_eq!(fallback_response.body.as_ref(), INDEX_BODY);
    }

    #[test]
    fn returns_index_file_for_missing_assets_via_rule() {
        let mut state = State::default();
        let system_context = mock_system_context();

        const INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>Index</html>";
        const OTHER_BODY: &[u8] = b"<!DOCTYPE html><html>Other</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX_BODY]),
                AssetBuilder::new("/other.html", "text/html")
                    .with_encoding("identity", vec![OTHER_BODY]),
            ],
        );
        // Without a rule the canister no longer auto-falls-back to /index.html.
        set_root_spa_rule(&mut state, "/index.html");

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/missing.html")
                .with_header("Accept-Encoding", "gzip,identity")
                .build(),
        );

        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), INDEX_BODY);
    }

    #[test]
    fn no_implicit_aliasing_without_rules() {
        let mut state = State::default();
        let system_context = mock_system_context();
        const BODY: &[u8] = b"<!DOCTYPE html><html></html>";
        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/foo.html", "text/html").with_encoding("identity", vec![BODY]),
                AssetBuilder::new("/blog/index.html", "text/html")
                    .with_encoding("identity", vec![BODY]),
            ],
        );

        for missing in &["/foo", "/foo/", "/blog", "/blog/"] {
            let response = state.http_request(RequestBuilder::get(*missing).build(), &[], TEST_NOW);
            assert_eq!(
                response.status_code, 404,
                "expected 404 for {missing}, got {}",
                response.status_code
            );
        }
        let response = certified_http_request(&state, RequestBuilder::get("/foo.html").build());
        assert_eq!(response.status_code, 200);
    }

    #[test]
    fn aliases_via_explicit_rules() {
        // Migrated from `support_aliases`: what used to be built-in `.html` /
        // `index.html` aliasing is now expressed as user-supplied 200 rules.
        let mut state = State::default();
        let system_context = mock_system_context();
        const INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>index</html>";
        const SUBDIR_INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>subdir index</html>";
        const FILE_BODY: &[u8] = b"<!DOCTYPE html><html>file body</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![FILE_BODY]),
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![INDEX_BODY]),
                AssetBuilder::new("/subdirectory/index.html", "text/html")
                    .with_encoding("identity", vec![SUBDIR_INDEX_BODY]),
            ],
        );
        set_exact_rewrite_rules(
            &mut state,
            &[
                ("/contents", "/contents.html"),
                ("/", "/index.html"),
                ("/subdirectory/index", "/subdirectory/index.html"),
                ("/subdirectory/", "/subdirectory/index.html"),
                ("/subdirectory", "/subdirectory/index.html"),
            ],
        );

        let normal_request =
            certified_http_request(&state, RequestBuilder::get("/contents.html").build());
        assert_eq!(normal_request.body.as_ref(), FILE_BODY);

        let alias_add_html =
            certified_http_request(&state, RequestBuilder::get("/contents").build());
        assert_eq!(alias_add_html.body.as_ref(), FILE_BODY);

        let root_alias = certified_http_request(&state, RequestBuilder::get("/").build());
        assert_eq!(root_alias.body.as_ref(), INDEX_BODY);

        let subdirectory_index_alias =
            certified_http_request(&state, RequestBuilder::get("/subdirectory/index").build());
        assert_eq!(subdirectory_index_alias.body.as_ref(), SUBDIR_INDEX_BODY);

        let subdirectory_index_alias_2 =
            certified_http_request(&state, RequestBuilder::get("/subdirectory/").build());
        assert_eq!(subdirectory_index_alias_2.body.as_ref(), SUBDIR_INDEX_BODY);

        let subdirectory_index_alias_3 =
            certified_http_request(&state, RequestBuilder::get("/subdirectory").build());
        assert_eq!(subdirectory_index_alias_3.body.as_ref(), SUBDIR_INDEX_BODY);
    }

    #[test]
    fn rule_aliasing_persists_through_upgrade() {
        // Migrated from `alias_behavior_persists_through_upgrade`: rules survive
        // the upgrade and serve correctly afterward.
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let system_context = mock_system_context();
        const SUBDIR_INDEX_BODY: &[u8] = b"<!DOCTYPE html><html>subdir index</html>";
        const FILE_BODY: &[u8] = b"<!DOCTYPE html><html>file body</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![FILE_BODY]),
                AssetBuilder::new("/subdirectory/index.html", "text/html")
                    .with_encoding("identity", vec![SUBDIR_INDEX_BODY]),
            ],
        );
        // No rule for /contents → no alias to /contents.html (used to be the
        // "aliasing disabled" path); still install one for the subdirectory.
        set_exact_rewrite_rule(&mut state, "/subdirectory", "/subdirectory/index.html");

        let no_alias = state.http_request(RequestBuilder::get("/contents").build(), &[], TEST_NOW);
        assert_eq!(no_alias.status_code, 404);

        let other = certified_http_request(&state, RequestBuilder::get("/subdirectory").build());
        assert_eq!(other.body.as_ref(), SUBDIR_INDEX_BODY);

        let state = upgrade(state, memory.clone());

        let no_alias = state.http_request(RequestBuilder::get("/contents").build(), &[], TEST_NOW);
        assert_eq!(no_alias.status_code, 404);
        let other = certified_http_request(&state, RequestBuilder::get("/subdirectory").build());
        assert_eq!(other.body.as_ref(), SUBDIR_INDEX_BODY);
    }

    #[test]
    fn rule_aliasing_name_clash() {
        // Migrated from `aliasing_name_clash`: an asset at the rule's source
        // shadows the rule.
        let mut state = State::default();
        let system_context = mock_system_context();
        const FILE_BODY: &[u8] = b"<!DOCTYPE html><html>file body</html>";
        const FILE_BODY_2: &[u8] = b"<!DOCTYPE html><html>second body</html>";

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents.html", "text/html")
                    .with_encoding("identity", vec![FILE_BODY]),
            ],
        );
        set_exact_rewrite_rule(&mut state, "/contents", "/contents.html");

        let via_rule = certified_http_request(&state, RequestBuilder::get("/contents").build());
        assert_eq!(via_rule.body.as_ref(), FILE_BODY);

        create_assets(
            &mut state,
            &system_context,
            vec![
                AssetBuilder::new("/contents", "text/html")
                    .with_encoding("identity", vec![FILE_BODY_2]),
            ],
        );

        let asset_wins = certified_http_request(&state, RequestBuilder::get("/contents").build());
        assert_eq!(asset_wins.body.as_ref(), FILE_BODY_2);

        state.delete_asset(DeleteAssetArguments {
            key: "/contents".to_string(),
        });
        state.on_redirect_rules_change();

        let rule_visible_again =
            certified_http_request(&state, RequestBuilder::get("/contents").build());
        assert_eq!(rule_visible_again.body.as_ref(), FILE_BODY);
    }
}

/// The certified, canister-injected `ic_env` cookie (the IC root key + `PUBLIC_*`
/// env vars, layered onto every `text/html` response).
mod env_cookie {
    use super::*;
    use crate::runtime::CanisterEnv;

    /// A deterministic, correctly-sized (133-byte DER) mock root key. The client
    /// lib asserts exactly this length when hex-decoding `ic_root_key`.
    fn mock_root_key() -> Vec<u8> {
        (0..133u32).map(|i| i as u8).collect()
    }

    /// A mock env snapshot carrying the given (already `PUBLIC_`-filtered) vars.
    fn env_with(vars: &[(&str, &str)]) -> CanisterEnv {
        CanisterEnv {
            root_key: mock_root_key(),
            public_vars: vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// All values of a (case-insensitive) response header, in order.
    fn all_headers<'a>(response: &'a HttpResponse, name: &str) -> Vec<&'a str> {
        response
            .headers
            .iter()
            .filter(|(h, _)| h.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Client-side `decodeURIComponent`, reproduced for assertions: percent-decodes
    /// the visible cookie value exactly as the browser does before the lib parses it.
    fn client_decode(value: &str) -> String {
        percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .unwrap()
            .to_string()
    }

    /// Reproduces the `@icp-sdk/core/agent/canister-env` parse exactly: the
    /// browser exposes only the part of `Set-Cookie` before the first `;` via
    /// `document.cookie`; the lib then strips `ic_env=`, `decodeURIComponent`s,
    /// splits on `&` / first-`=`, and hex-decodes `ic_root_key`.
    fn parse_like_client(set_cookie: &str) -> (Vec<u8>, BTreeMap<String, String>) {
        let visible = set_cookie.split(';').next().unwrap().trim();
        let encoded = visible.strip_prefix("ic_env=").expect("ic_env= prefix");
        let decoded = client_decode(encoded);
        let mut root_key = None;
        let mut vars = BTreeMap::new();
        for entry in decoded.split('&') {
            let eq = entry.find('=').expect("entry has '='");
            let (k, v) = (&entry[..eq], &entry[eq + 1..]);
            if k == "ic_root_key" {
                root_key = Some(hex::decode(v).unwrap());
            } else {
                vars.insert(k.to_string(), v.to_string());
            }
        }
        (root_key.expect("ic_root_key present"), vars)
    }

    /// Mirrors `canister_core::post_upgrade`: a fresh `State` over the same
    /// memory, recapturing the env snapshot *before* the derived-state rebuild.
    fn upgrade_with_env(state: State, memory: DefaultMemoryImpl, env: &CanisterEnv) -> State {
        drop(state);
        let mut restored = State::new(memory);
        restored.store_env(env);
        restored.post_upgrade_rebuild();
        restored
    }

    fn html_asset(key: &str, body: &'static [u8]) -> AssetBuilder {
        AssetBuilder::new(key, "text/html").with_encoding("identity", vec![body])
    }

    #[test]
    fn no_cookie_before_first_refresh() {
        // A fresh install captures no env (there is no `#[init]`), so HTML
        // responses carry no cookie until the first `refresh_env`.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![html_asset("/index.html", b"<html></html>")],
        );

        let resp = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        assert_eq!(resp.status_code, 200);
        assert!(all_headers(&resp, "set-cookie").is_empty());
    }

    #[test]
    fn cookie_present_and_certified_on_html() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![html_asset("/page.html", b"<html></html>")],
        );
        refresh_env(
            &mut state,
            &env_with(&[("PUBLIC_API_URL", "https://example.com")]),
        );

        // `certified_http_request` panics unless the witness verifies — so it
        // passing *is* the assertion that the cookie is certified.
        let resp = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        assert_eq!(resp.status_code, 200);
        // Both attribute variants of the snapshot are served and certified; see
        // `asset::render_env_cookies` for why a single variant cannot cover every
        // client.
        let cookies = all_headers(&resp, "set-cookie");
        assert_eq!(cookies.len(), 2);
        assert!(
            cookies.iter().all(|c| c.starts_with("ic_env=")),
            "got: {cookies:?}"
        );
        assert!(cookies[0].ends_with("; Secure; SameSite=Lax"));
        assert!(cookies[1].ends_with("; Secure; SameSite=None; Partitioned"));
    }

    #[test]
    fn cookie_absent_on_non_html() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/app.js", "text/javascript")
                    .with_encoding("identity", vec![b"//js".as_ref()]),
                AssetBuilder::new("/style.css", "text/css")
                    .with_encoding("identity", vec![b"body{}".as_ref()]),
                AssetBuilder::new("/logo.png", "application/octet-stream")
                    .with_encoding("identity", vec![b"\x89PNG".as_ref()]),
            ],
        );
        refresh_env(&mut state, &env_with(&[("PUBLIC_X", "1")]));

        for path in ["/app.js", "/style.css", "/logo.png"] {
            let resp = certified_http_request(&state, RequestBuilder::get(path).build());
            assert_eq!(resp.status_code, 200);
            assert!(
                all_headers(&resp, "set-cookie").is_empty(),
                "{path} must carry no cookie"
            );
        }
    }

    #[test]
    fn cookie_on_root_via_200_rewrite() {
        let mut state = State::default();
        let ctx = mock_system_context();
        const INDEX: &[u8] = b"<!DOCTYPE html><html>index</html>";
        create_assets(&mut state, &ctx, vec![html_asset("/index.html", INDEX)]);
        set_root_spa_rule(&mut state, "/index.html");
        refresh_env(&mut state, &env_with(&[("PUBLIC_X", "1")]));

        // `/` is served by the 200-rewrite alias to /index.html — the common SPA
        // entry point, which is not a direct asset hit.
        let root = certified_http_request(&state, RequestBuilder::get("/").build());
        assert_eq!(root.status_code, 200);
        assert_eq!(root.body.as_ref(), INDEX);
        let root_cookies = all_headers(&root, "set-cookie");
        assert_eq!(root_cookies.len(), 2);
        assert!(root_cookies.iter().all(|c| c.starts_with("ic_env=")));

        // The direct hit carries it too.
        let direct = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        assert!(all_headers(&direct, "set-cookie")[0].starts_with("ic_env="));
    }

    #[test]
    fn cookie_roundtrips_client_lib_algorithm() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![html_asset("/index.html", b"<html></html>")],
        );

        // Mix PUBLIC_ and non-PUBLIC vars; only the former reach the cookie.
        let env = CanisterEnv::from_raw(
            mock_root_key(),
            [
                (
                    "PUBLIC_API_URL".to_string(),
                    "https://api.example.com".to_string(),
                ),
                (
                    "PUBLIC_CANISTER_ID:backend".to_string(),
                    "ryjl3-tyaaa-aaaaa-aaaba-cai".to_string(),
                ),
                ("SECRET_KEY".to_string(), "do-not-leak".to_string()),
                ("DATABASE_URL".to_string(), "postgres://nope".to_string()),
            ],
        );
        refresh_env(&mut state, &env);

        let resp = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        let cookie = all_headers(&resp, "set-cookie")[0];

        let (root_key, vars) = parse_like_client(cookie);
        assert_eq!(root_key.len(), 133);
        assert_eq!(root_key, mock_root_key());
        assert_eq!(
            vars.get("PUBLIC_API_URL").map(String::as_str),
            Some("https://api.example.com")
        );
        assert_eq!(
            vars.get("PUBLIC_CANISTER_ID:backend").map(String::as_str),
            Some("ryjl3-tyaaa-aaaaa-aaaba-cai")
        );
        // Non-PUBLIC vars are excluded — the prefix is the security boundary.
        assert!(!vars.contains_key("SECRET_KEY"));
        assert!(!vars.contains_key("DATABASE_URL"));
        assert_eq!(vars.len(), 2);

        // Entries are emitted in sorted order: root key first, then sorted vars.
        let visible = cookie.split(';').next().unwrap().trim();
        let decoded = client_decode(visible.strip_prefix("ic_env=").unwrap());
        let keys: Vec<&str> = decoded
            .split('&')
            .map(|e| &e[..e.find('=').unwrap()])
            .collect();
        assert_eq!(
            keys,
            vec![
                "ic_root_key",
                "PUBLIC_API_URL",
                "PUBLIC_CANISTER_ID:backend"
            ]
        );
    }

    #[test]
    fn refresh_env_swaps_value_and_leaves_non_html_untouched() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/page.html", b"<html></html>"),
                AssetBuilder::new("/app.js", "text/javascript")
                    .with_encoding("identity", vec![b"//js".as_ref()]),
            ],
        );

        refresh_env(&mut state, &env_with(&[("PUBLIC_X", "one")]));
        let html1 = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        let cookie1 = all_headers(&html1, "set-cookie")[0].to_string();
        let js1 = certified_http_request(&state, RequestBuilder::get("/app.js").build());
        assert!(all_headers(&js1, "set-cookie").is_empty());

        // A second snapshot swaps the value; the new cookie is certified.
        refresh_env(&mut state, &env_with(&[("PUBLIC_X", "two")]));
        let html2 = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        let cookie2 = all_headers(&html2, "set-cookie")[0].to_string();
        assert_ne!(cookie1, cookie2);
        let (_, vars2) = parse_like_client(&cookie2);
        assert_eq!(vars2.get("PUBLIC_X").map(String::as_str), Some("two"));

        // The old value is no longer certified: re-serving it fails verification.
        let mut stale = html2.clone();
        for (h, v) in stale.headers.iter_mut() {
            if h.eq_ignore_ascii_case("set-cookie") {
                *v = cookie1.clone();
            }
        }
        let req = RequestBuilder::get("/page.html").build();
        assert!(
            !verify_response(&state, &req, &stale).unwrap_or(false),
            "stale cookie must not verify against the refreshed tree"
        );

        // The JS asset is unaffected: still no cookie, still verifies.
        let js2 = certified_http_request(&state, RequestBuilder::get("/app.js").build());
        assert!(all_headers(&js2, "set-cookie").is_empty());
    }

    #[test]
    fn coexists_with_user_set_cookie() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/page.html", b"<html></html>")
                    .with_header("Set-Cookie", "session=xyz; Path=/"),
            ],
        );
        refresh_env(&mut state, &env_with(&[("PUBLIC_X", "1")]));

        // Passing certification proves the gateway/`ic-certification` accepts a
        // `set-cookie` listed twice in the certificate expression.
        let resp = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        let cookies = all_headers(&resp, "set-cookie");
        assert_eq!(cookies.len(), 3, "user cookie + both env cookies coexist");
        assert!(cookies.iter().any(|c| c.contains("session=xyz")));
        assert_eq!(
            cookies.iter().filter(|c| c.starts_with("ic_env=")).count(),
            2
        );
    }

    #[test]
    fn cookie_survives_upgrade_roundtrip() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();
        const INDEX: &[u8] = b"<!DOCTYPE html><html>index</html>";
        create_assets(&mut state, &ctx, vec![html_asset("/index.html", INDEX)]);
        let env = env_with(&[("PUBLIC_X", "kept")]);
        refresh_env(&mut state, &env);

        let before = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        let cookie_before = all_headers(&before, "set-cookie")[0].to_string();

        let state = upgrade_with_env(state, memory.clone(), &env);

        let after = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        let cookie_after = all_headers(&after, "set-cookie")[0].to_string();
        assert_eq!(cookie_before, cookie_after);
        let (rk, vars) = parse_like_client(&cookie_after);
        assert_eq!(rk.len(), 133);
        assert_eq!(vars.get("PUBLIC_X").map(String::as_str), Some("kept"));
    }

    #[test]
    fn capture_at_sync_start_recertifies_only_on_change() {
        // `capture_env_at_sync_start` is what the entry layer calls at the start
        // of every sync. The asset here is never re-synced after the first
        // capture, so it exercises the correctness guarantee: an env change must
        // re-certify even assets the sync doesn't touch, or they'd serve a new
        // cookie against an old-cookie certificate.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![html_asset("/page.html", b"<html></html>")],
        );

        // First capture (was `None`): the cookie is published and certified.
        capture_env_in_sync(&mut state, &env_with(&[("PUBLIC_X", "one")]));
        let r1 = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        let cookie1 = all_headers(&r1, "set-cookie")[0].to_string();
        assert!(
            parse_like_client(&cookie1)
                .1
                .get("PUBLIC_X")
                .is_some_and(|v| v == "one")
        );

        // Capturing the *same* env again is a no-op: still certified, unchanged.
        capture_env_in_sync(&mut state, &env_with(&[("PUBLIC_X", "one")]));
        let r2 = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        assert_eq!(all_headers(&r2, "set-cookie")[0], cookie1);

        // A *changed* env re-certifies the (untouched) asset: it now serves and
        // certifies the new cookie, and the old value no longer verifies.
        capture_env_in_sync(&mut state, &env_with(&[("PUBLIC_X", "two")]));
        let r3 = certified_http_request(&state, RequestBuilder::get("/page.html").build());
        let cookie3 = all_headers(&r3, "set-cookie")[0].to_string();
        assert_ne!(cookie1, cookie3);
        assert!(
            parse_like_client(&cookie3)
                .1
                .get("PUBLIC_X")
                .is_some_and(|v| v == "two")
        );

        let mut stale = r3.clone();
        for (h, v) in stale.headers.iter_mut() {
            if h.eq_ignore_ascii_case("set-cookie") {
                *v = cookie1.clone();
            }
        }
        let req = RequestBuilder::get("/page.html").build();
        assert!(
            !verify_response(&state, &req, &stale).unwrap_or(false),
            "the pre-change cookie must not verify after capture re-certified it"
        );
    }
}

// ───────── access protection ─────────
//
// These tests drive real responses through the actual boundary-node verifier
// (`certified_http_request` → `verify_response`), so a passing assertion means
// the gateway would accept the response — the multi-response-per-path scheme the
// feasibility study proved, now exercised end to end against `State`.
mod access_protection {
    use super::*;

    const HTML: &[u8] = b"<!DOCTYPE html><html><body>secret</body></html>";
    const JS: &[u8] = b"console.log(1)";
    const LOGIN: &[u8] = b"<html><body>login form</body></html>";
    const LOGIN_PAGE: &str = "/login.html";

    fn html_asset(name: &str, body: &'static [u8]) -> AssetBuilder {
        AssetBuilder::new(name, "text/html").with_encoding("identity", vec![body])
    }

    fn cookie(value: &str) -> String {
        format!("certified_assets_access={value}")
    }

    /// index.html + app.js + the login page, protection on, one long-lived token
    /// "secret" labelled "owner".
    fn protected_state() -> State {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                AssetBuilder::new("/app.js", "application/javascript")
                    .with_encoding("identity", vec![JS]),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();
        state
    }

    #[test]
    fn public_app_is_unchanged() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(&mut state, &ctx, vec![html_asset("/index.html", HTML)]);
        let r = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        assert_eq!(r.status_code, 200);
        // No access protection, no forced no-store.
        assert!(lookup_header(&r, "cache-control").is_none());
        assert_eq!(state.check_protection_status(), ProtectionStatus::Disabled);
    }

    #[test]
    fn unauthenticated_html_gets_certified_redirect() {
        let state = protected_state();
        let r = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        assert_eq!(r.status_code, 307);
        assert_eq!(lookup_header(&r, "location"), Some(LOGIN_PAGE));
        assert_eq!(lookup_header(&r, "cache-control"), Some("no-store"));
    }

    #[test]
    fn an_asset_taking_over_a_rule_source_keeps_its_unauthenticated_redirect() {
        // An exact rule at `/x.html` certifies a `307 → login` sibling there,
        // the very leaf an HTML asset at `/x.html` certifies for itself. When
        // such an asset arrives and shadows the rule, retracting the rule's
        // leaves must not take the asset's with them.
        use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};
        let mut state = protected_state();
        let ctx = mock_system_context();
        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Exact("/x.html".into()),
                    to: "/index.html".into(),
                    status: 307,
                    headers: vec![],
                }],
            })],
            &ctx,
        );
        let r = certified_http_request(&state, RequestBuilder::get("/x.html").build());
        assert_eq!(r.status_code, 307);

        create_assets(&mut state, &ctx, vec![html_asset("/x.html", HTML)]);
        let r = certified_http_request(&state, RequestBuilder::get("/x.html").build());
        assert_eq!(r.status_code, 307);
        assert_eq!(lookup_header(&r, "location"), Some(LOGIN_PAGE));
    }

    #[test]
    fn unauthenticated_non_html_gets_certified_401() {
        let state = protected_state();
        let r = certified_http_request(&state, RequestBuilder::get("/app.js").build());
        assert_eq!(r.status_code, 401);
        assert_eq!(lookup_header(&r, "cache-control"), Some("no-store"));
    }

    #[test]
    fn valid_cookie_serves_asset_with_no_store() {
        let state = protected_state();
        let r = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build(),
        );
        assert_eq!(r.status_code, 200);
        assert_eq!(r.body.as_ref(), HTML);
        assert_eq!(lookup_header(&r, "cache-control"), Some("no-store"));
    }

    #[test]
    fn valid_cookie_among_other_cookies_serves_asset() {
        // The browser concatenates ic_env + analytics + certified_assets_access; access protection picks
        // ours out by plain string parsing.
        let state = protected_state();
        let r = certified_http_request(
            &state,
            RequestBuilder::get("/app.js")
                .with_header(
                    "Cookie",
                    "ic_env=xyz; certified_assets_access=secret; analytics=1",
                )
                .build(),
        );
        assert_eq!(r.status_code, 200);
        assert_eq!(r.body.as_ref(), JS);
    }

    #[test]
    fn wrong_cookie_is_rejected() {
        let state = protected_state();
        let r = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("WRONG"))
                .build(),
        );
        assert_eq!(r.status_code, 307);
    }

    #[test]
    fn login_page_is_exempt() {
        let state = protected_state();
        // GET the login page with no cookie still serves the page.
        let r = certified_http_request(&state, RequestBuilder::get(LOGIN_PAGE).build());
        assert_eq!(r.status_code, 200);
        assert_eq!(r.body.as_ref(), LOGIN);
    }

    #[test]
    fn redeem_success_sets_cookie() {
        let state = protected_state();
        let r = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=secret")
                .build(),
        );
        assert_eq!(r.status_code, 302);
        assert_eq!(lookup_header(&r, "location"), Some("/"));
        let cookies: Vec<&str> = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies.len(), 2, "got: {cookies:?}");
        assert!(
            cookies
                .iter()
                .all(|c| c.contains("certified_assets_access=secret") && c.contains("HttpOnly")),
            "got: {cookies:?}"
        );
        // Accepted everywhere: `Lax` for clients that reject `SameSite=None`, and a
        // partitioned cross-site cookie so the credential survives a cross-site
        // iframe (Caffeine-style preview).
        assert!(cookies[0].contains("SameSite=Lax"), "got: {cookies:?}");
        assert!(
            cookies[1].contains("SameSite=None") && cookies[1].contains("Partitioned"),
            "got: {cookies:?}"
        );
    }

    #[test]
    fn redeem_failure_returns_401() {
        let state = protected_state();
        let r = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=nope")
                .build(),
        );
        assert_eq!(r.status_code, 401);
    }

    #[test]
    fn expired_token_is_rejected() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("secret".into(), "owner".into(), 1, TEST_NOW)
            .unwrap();

        // Valid at issue time.
        let ok = certified_http_request_at(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build(),
            TEST_NOW,
        );
        assert_eq!(ok.status_code, 200);

        // Rejected once past expiry (the 307 still verifies).
        let later = TEST_NOW + 5_000_000_000;
        let expired = certified_http_request_at(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build(),
            later,
        );
        assert_eq!(expired.status_code, 307);
    }

    #[test]
    fn revoke_is_live() {
        let mut state = protected_state();
        let authed = || {
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build()
        };
        assert_eq!(certified_http_request(&state, authed()).status_code, 200);

        state.revoke_token("owner");

        assert_eq!(certified_http_request(&state, authed()).status_code, 307);
        // The redeem response is gone too.
        let redeem = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=secret")
                .build(),
        );
        assert_eq!(redeem.status_code, 401);
    }

    #[test]
    fn spa_route_with_root_rule() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        set_root_spa_rule(&mut state, "/index.html");
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();

        // Unauthenticated SPA route -> certified root-wildcard 307.
        let r = certified_http_request(&state, RequestBuilder::get("/some/spa/route").build());
        assert_eq!(r.status_code, 307);
        assert_eq!(lookup_header(&r, "location"), Some(LOGIN_PAGE));

        // Authenticated SPA route -> the rewrite serves index.html.
        let authed = certified_http_request(
            &state,
            RequestBuilder::get("/some/spa/route")
                .with_header("Cookie", cookie("secret"))
                .build(),
        );
        assert_eq!(authed.status_code, 200);
        assert_eq!(authed.body.as_ref(), HTML);
    }

    #[test]
    fn exact_rewrite_rule_path() {
        // `/ -> /index.html` (200 rewrite): an unauthenticated GET `/` must get a
        // certified 307 at the exact rule location (a root wildcard would be
        // rejected for a path that has an exact entry).
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        set_exact_rewrite_rule(&mut state, "/", "/index.html");
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();

        let r = certified_http_request(&state, RequestBuilder::get("/").build());
        assert_eq!(r.status_code, 307);
        let authed = certified_http_request(
            &state,
            RequestBuilder::get("/")
                .with_header("Cookie", cookie("secret"))
                .build(),
        );
        assert_eq!(authed.status_code, 200);
    }

    #[test]
    fn true_404_redirects_unauthenticated() {
        let state = protected_state();
        let r = certified_http_request(&state, RequestBuilder::get("/does-not-exist").build());
        assert_eq!(r.status_code, 307);
        assert_eq!(lookup_header(&r, "location"), Some(LOGIN_PAGE));
    }

    #[test]
    fn enable_first_then_sync_heals_status() {
        let mut state = State::default();
        let ctx = mock_system_context();

        // Enable on an empty canister (the secure ordering): degraded until synced.
        enable_protection(&mut state, LOGIN_PAGE);
        assert_eq!(
            state.check_protection_status(),
            ProtectionStatus::EnabledLoginPageMissing {
                login_page: LOGIN_PAGE.into()
            }
        );
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();

        // Sync content including the login page; assets are born protected.
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        assert_eq!(
            state.check_protection_status(),
            ProtectionStatus::Enabled {
                login_page: LOGIN_PAGE.into()
            }
        );

        assert_eq!(
            certified_http_request(&state, RequestBuilder::get("/index.html").build()).status_code,
            307
        );
        let authed = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build(),
        );
        assert_eq!(authed.status_code, 200);
        // The redeem cert was re-asserted after the page synced over its subtree.
        let redeem = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=secret")
                .build(),
        );
        assert_eq!(redeem.status_code, 302);
    }

    #[test]
    fn disable_returns_to_public() {
        let mut state = protected_state();
        disable_protection(&mut state);
        assert_eq!(state.check_protection_status(), ProtectionStatus::Disabled);
        let r = certified_http_request(&state, RequestBuilder::get("/index.html").build());
        assert_eq!(r.status_code, 200);
        assert!(lookup_header(&r, "cache-control").is_none());
        assert!(state.list_tokens().is_empty());
    }

    #[test]
    fn protection_survives_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                html_asset("/index.html", HTML),
                html_asset(LOGIN_PAGE, LOGIN),
            ],
        );
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();

        let state = upgrade(state, memory);

        assert_eq!(
            state.check_protection_status(),
            ProtectionStatus::Enabled {
                login_page: LOGIN_PAGE.into()
            }
        );
        assert_eq!(
            certified_http_request(&state, RequestBuilder::get("/index.html").build()).status_code,
            307
        );
        let authed = certified_http_request(
            &state,
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie("secret"))
                .build(),
        );
        assert_eq!(authed.status_code, 200);
        // Redeem leaf re-inserted from its stored path on upgrade.
        let redeem = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=secret")
                .build(),
        );
        assert_eq!(redeem.status_code, 302);
    }

    #[test]
    fn list_tokens_reports_labels() {
        let mut state = protected_state();
        state
            .issue_token("preview-token".into(), "preview".into(), 60, TEST_NOW)
            .unwrap();
        let labels: Vec<String> = state.list_tokens().into_iter().map(|t| t.label).collect();
        assert!(labels.contains(&"owner".to_string()));
        assert!(labels.contains(&"preview".to_string()));
    }

    #[test]
    fn reissuing_a_label_rotates_the_token() {
        // The label is the unique identifier: re-issuing "owner" with a new value
        // replaces the old one — old value stops working (access protection + redeem), new works,
        // and there's still exactly one token under that label.
        let mut state = protected_state(); // token "secret" labelled "owner"
        state
            .issue_token("rotated".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();

        assert_eq!(state.list_tokens().len(), 1);

        let with = |v: &str| {
            RequestBuilder::get("/index.html")
                .with_header("Cookie", cookie(v))
                .build()
        };
        assert_eq!(
            certified_http_request(&state, with("secret")).status_code,
            307
        );
        assert_eq!(
            certified_http_request(&state, with("rotated")).status_code,
            200
        );

        // The old value's redeem cert was dropped; the new one's was added.
        let redeem = |v: &str| {
            certified_http_request(
                &state,
                RequestBuilder::post(LOGIN_PAGE)
                    .with_body(format!("token={v}"))
                    .build(),
            )
            .status_code
        };
        assert_eq!(redeem("secret"), 401);
        assert_eq!(redeem("rotated"), 302);
    }

    #[test]
    fn expired_tokens_swept_on_issue() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(&mut state, &ctx, vec![html_asset(LOGIN_PAGE, LOGIN)]);
        enable_protection(&mut state, LOGIN_PAGE);
        state
            .issue_token("old".into(), "old".into(), 1, TEST_NOW)
            .unwrap();
        assert_eq!(state.list_tokens().len(), 1);

        // Issuing well after the first expired sweeps it.
        let later = TEST_NOW + 5_000_000_000;
        state
            .issue_token("new".into(), "new".into(), 3600, later)
            .unwrap();
        let labels: Vec<String> = state.list_tokens().into_iter().map(|t| t.label).collect();
        assert_eq!(labels, vec!["new".to_string()]);
    }

    #[test]
    fn issue_token_requires_protection_enabled() {
        let mut state = State::default();
        let err = state
            .issue_token("v".into(), "l".into(), 60, TEST_NOW)
            .unwrap_err();
        assert!(err.contains("not enabled"), "got: {err}");
    }
}

mod authorization {
    use super::*;

    #[test]
    fn authorize_and_deauthorize_toggle_membership() {
        let mut state = State::default();
        let p = some_principal();

        assert!(!state.is_authorized(&p));

        state.authorize(p);
        assert!(state.is_authorized(&p));
        assert_eq!(state.list_authorized(), vec![p]);

        // Re-authorizing is idempotent (set semantics).
        state.authorize(p);
        assert_eq!(state.list_authorized().len(), 1);

        state.deauthorize(&p);
        assert!(!state.is_authorized(&p));
        assert!(state.list_authorized().is_empty());
    }

    #[test]
    fn authorized_set_survives_stable_roundtrip() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let p = some_principal();
        state.authorize(p);

        let restored = upgrade(state, memory.clone());

        assert!(restored.is_authorized(&p));
    }
}

/// By-proposal deploys: a sync in governance mode prepares rather than
/// publishes, and only the approver's commit makes the prepared state live.
///
/// The property under test throughout is that **a prepare is invisible**: served
/// responses, `get_asset_details`, and the cached state hash all stay exactly as
/// they were until the commit, which is the single instant everything changes.
mod governance {
    use super::*;
    use wire_types::ProposedState;

    fn approver() -> Principal {
        Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()
    }

    /// Puts the canister in by-proposal mode.
    fn enable(state: &mut State) {
        state.set_governance_approver(Some(approver())).unwrap();
    }

    /// The hash a staged batch says committing it will produce.
    fn staged_hash(state: &State) -> [u8; 32] {
        match state.proposed_state() {
            ProposedState::Staged {
                prospective_state_hash,
                ..
            } => hex::decode(prospective_state_hash)
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap(),
            other => panic!("expected a staged batch, got {other:?}"),
        }
    }

    #[test]
    fn governance_is_off_by_default() {
        let state = State::default();
        assert_eq!(state.governance_approver(), None);
        assert!(!state.is_governance_approver(&approver()));
        assert!(matches!(state.proposed_state(), ProposedState::None));
    }

    #[test]
    fn a_prepare_changes_nothing_that_is_served() {
        let mut state = State::default();
        let ctx = mock_system_context();

        const V1: &[u8] = b"<html>v1</html>";
        const V2: &[u8] = b"<html>v2 is much longer than v1</html>";

        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![V1])],
        );
        let live_hash = state.cached_state_hash();
        let live_details = state.get_asset_details(None);

        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![V2])],
        );

        // Everything an outside observer can see is untouched.
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(V1));
        assert_eq!(
            state.cached_state_hash(),
            live_hash,
            "a prepare leaves the live hash valid for the whole voting period"
        );
        assert_eq!(state.get_asset_details(None).len(), live_details.len());
        assert_eq!(state.get_asset_details(None)[0].key, "/index.html");

        // But a batch is staged, committing to a different hash.
        let prospective = staged_hash(&state);
        assert_ne!(prospective, live_hash);
    }

    #[test]
    fn commit_publishes_the_prepared_state_and_its_hash() {
        let mut state = State::default();
        let ctx = mock_system_context();

        const V1: &[u8] = b"<html>v1</html>";
        const V2: &[u8] = b"<html>v2</html>";

        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![V1])],
        );
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![V2])],
        );

        let prospective = staged_hash(&state);
        assert_eq!(
            state.commit_proposed_state(prospective).unwrap(),
            prospective
        );

        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(V2));
        assert_eq!(state.cached_state_hash(), prospective);
        assert!(matches!(state.proposed_state(), ProposedState::None));
    }

    /// The load-bearing claim of the whole design: the hash a prepare reports is
    /// the hash the canister reports after the commit — so a number computed
    /// offline from source, and voted on, is the number that ends up live.
    #[test]
    fn the_prospective_hash_equals_the_post_commit_hash() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![b"a"]),
                AssetBuilder::new("/old.css", "text/css").with_encoding("identity", vec![b"old"]),
            ],
        );
        enable(&mut state);

        // A realistic deploy: one asset changed, one added, one deleted.
        let session_id = start_session(&mut state, &ctx);
        let mut operations = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"changed"]),
                AssetBuilder::new("/new.js", "text/javascript")
                    .with_encoding("identity", vec![b"new"]),
            ],
            session_id,
        );
        operations.push(Operation::DeleteAsset(DeleteAssetArguments {
            key: "/old.css".to_string(),
        }));
        execute_all(&mut state, session_id, operations, &ctx);

        let prospective = staged_hash(&state);
        state.commit_proposed_state(prospective).unwrap();

        // Recomputing from scratch over the committed state must agree — the
        // prepare-time fold and a full recompute are the same number.
        assert_eq!(state.recompute_state_hash(), prospective);
        assert_eq!(
            body_of(&state, "/index.html").as_deref(),
            Some(&b"changed"[..])
        );
        assert_eq!(body_of(&state, "/new.js").as_deref(), Some(&b"new"[..]));
        assert_eq!(body_of(&state, "/old.css"), None);
    }

    #[test]
    fn commit_rejects_a_hash_the_batch_does_not_commit_to() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
        );
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v2"]),
            ],
        );

        let err = state.commit_proposed_state([7u8; 32]).unwrap_err();
        assert!(err.contains("state hash mismatch"), "{err}");
        // Nothing was published, and the batch is still there to be committed
        // with the right hash.
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
        assert!(matches!(
            state.proposed_state(),
            ProposedState::Staged { .. }
        ));
    }

    #[test]
    fn commit_is_refused_without_a_staged_batch() {
        let mut state = State::default();
        enable(&mut state);
        let err = state.commit_proposed_state([0u8; 32]).unwrap_err();
        assert!(err.contains("no prepared batch"), "{err}");
    }

    #[test]
    fn commit_is_refused_while_the_preparing_sync_is_unfinished() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);

        let session_id = start_session(&mut state, &ctx);
        assert!(matches!(
            state.proposed_state(),
            ProposedState::Preparing { .. }
        ));
        let err = state.commit_proposed_state([0u8; 32]).unwrap_err();
        assert!(err.contains("incomplete"), "{err}");
        let _ = session_id;
    }

    #[test]
    fn a_maintenance_job_taking_over_an_abandoned_prepare_discards_it() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);
        start_session(&mut state, &ctx);
        assert!(matches!(
            state.proposed_state(),
            ProposedState::Preparing { .. }
        ));

        let later = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS,
        };
        let session = state.enable_protection(some_principal(), "/login.html".into(), &later);
        run_maintenance(&mut state, session);
        assert!(matches!(state.proposed_state(), ProposedState::None));
    }

    #[test]
    fn discarding_a_proposal_leaves_a_running_maintenance_job_alone() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![b"x"]),
            ],
        );
        let session = state.enable_protection(some_principal(), "/login.html".into(), &ctx);
        state.discard_proposed_state();
        assert!(matches!(state.proposed_state(), ProposedState::None));
        run_maintenance(&mut state, session);
        assert!(!state.certification_pending());
    }

    #[test]
    fn a_maintenance_job_leaves_a_staged_batch_for_its_proposal() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![b"x"]),
            ],
        );
        let hash = staged_hash(&state);

        let session = state.enable_protection(some_principal(), "/login.html".into(), &ctx);
        run_maintenance(&mut state, session);
        assert_eq!(staged_hash(&state), hash);
        state.commit_proposed_state(hash).unwrap();
    }

    /// A staged batch is the canister's pending governance decision, so it holds
    /// the sync lock until it is committed or discarded — mirroring the old asset
    /// canister's "batch N is already proposed".
    #[test]
    fn a_staged_batch_blocks_further_syncs() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![b"x"]),
            ],
        );

        match state.start_sync(some_principal(), &ctx) {
            StartSyncResult::Busy { owner, .. } => assert_eq!(owner, some_principal()),
            other => panic!("expected Busy, got {other:?}"),
        }

        // Discarding releases it.
        state.discard_proposed_state();
        assert!(matches!(state.proposed_state(), ProposedState::None));
        assert!(matches!(
            state.start_sync(some_principal(), &ctx),
            StartSyncResult::Started { .. }
        ));
    }

    #[test]
    fn discarding_reclaims_the_content_a_prepare_staged() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
        );
        let live_hash = state.cached_state_hash();
        enable(&mut state);

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![vec![9u8; 4096]]),
            ],
        );
        state.discard_proposed_state();

        // The live asset and its hash survived the prepare *and* the discard.
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
        assert_eq!(state.cached_state_hash(), live_hash);
        assert!(matches!(state.proposed_state(), ProposedState::None));

        // And a fresh prepare/commit cycle still works afterwards.
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v2"]),
            ],
        );
        let prospective = staged_hash(&state);
        state.commit_proposed_state(prospective).unwrap();
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v2"[..]));
        assert_eq!(state.recompute_state_hash(), prospective);
    }

    /// Voting periods span days, and a canister can be upgraded mid-vote. A
    /// prepared batch is stable state, so it must still be committable after.
    #[test]
    fn a_prepared_batch_survives_an_upgrade() {
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
        );
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v2"]),
            ],
        );
        let prospective = staged_hash(&state);

        let mut restored = upgrade(state, memory.clone());

        assert_eq!(restored.governance_approver(), Some(approver()));
        assert_eq!(staged_hash(&restored), prospective);
        // Still serving the old content across the upgrade.
        assert_eq!(
            body_of(&restored, "/index.html").as_deref(),
            Some(&b"v1"[..])
        );

        restored.commit_proposed_state(prospective).unwrap();
        assert_eq!(
            body_of(&restored, "/index.html").as_deref(),
            Some(&b"v2"[..])
        );
        assert_eq!(restored.recompute_state_hash(), prospective);
    }

    /// The prospective hash describes live-plus-overlay, so it is only valid
    /// against the state it was folded over. If the live state moved underneath,
    /// the commit must refuse rather than install a hash that doesn't describe
    /// what it produced.
    #[test]
    fn commit_refuses_when_the_base_state_moved() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
        );
        enable(&mut state);
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v2"]),
            ],
        );
        let prospective = staged_hash(&state);

        // Simulate the live state drifting out from under the staged batch.
        state.cache_state_hash([1u8; 32]);

        let err = state.commit_proposed_state(prospective).unwrap_err();
        assert!(
            err.contains("changed since this batch was prepared"),
            "{err}"
        );
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
    }

    /// The reclamation rule a prepare must get right: content that is still
    /// serving may only be freed by the commit that displaces it, while content
    /// the same prepare allocated and then superseded is dead immediately.
    #[test]
    fn a_prepare_never_frees_live_content() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/keep.html", "text/html")
                    .with_encoding("identity", vec![b"keep"]),
                AssetBuilder::new("/doomed.css", "text/css")
                    .with_encoding("identity", vec![b"doomed"]),
            ],
        );
        enable(&mut state);

        // Stage a delete of one live asset, and write another key's content
        // twice within the same prepare (the second write supersedes the first).
        let session_id = start_session(&mut state, &ctx);
        let mut operations = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/keep.html", "text/html")
                    .with_encoding("identity", vec![b"first"]),
            ],
            session_id,
        );
        let base = state.chunks().len() as u64;
        state
            .upload_chunks(
                UploadChunksArguments {
                    session_id,
                    chunks: vec![ByteBuf::from(b"second".to_vec())],
                },
                &ctx,
            )
            .unwrap();
        operations.push(Operation::SetAssetContent(SetAssetContentArguments {
            key: "/keep.html".to_string(),
            encoding: Encoding::Identity,
            chunk_ids: vec![base],
            sha256: ByteBuf::from(sha2::Sha256::digest(b"second").to_vec()),
            chunk_sha256: vec![],
        }));
        operations.push(Operation::DeleteAsset(DeleteAssetArguments {
            key: "/doomed.css".to_string(),
        }));
        execute_all(&mut state, session_id, operations, &ctx);

        // Both live assets are still served, in full, from content the prepare
        // was not allowed to touch.
        assert_eq!(body_of(&state, "/keep.html").as_deref(), Some(&b"keep"[..]));
        assert_eq!(
            body_of(&state, "/doomed.css").as_deref(),
            Some(&b"doomed"[..])
        );

        let prospective = staged_hash(&state);
        state.commit_proposed_state(prospective).unwrap();

        assert_eq!(
            body_of(&state, "/keep.html").as_deref(),
            Some(&b"second"[..])
        );
        assert_eq!(body_of(&state, "/doomed.css"), None);
        assert_eq!(state.recompute_state_hash(), prospective);
    }

    #[test]
    fn redirect_rules_are_staged_and_published_by_the_commit() {
        use wire_types::{RedirectRule, RulePattern};

        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"hi"]),
            ],
        );
        enable(&mut state);

        let rule = RedirectRule {
            from: RulePattern::Exact("/old".to_string()),
            to: "/index.html".to_string(),
            status: 301,
            headers: vec![],
        };
        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetRedirectRules(
                wire_types::SetRedirectRulesArguments {
                    rules: vec![rule.clone()],
                },
            )],
            &ctx,
        );

        assert!(
            state.get_redirect_rules(0).is_empty(),
            "the rule is staged, not live"
        );
        let prospective = staged_hash(&state);
        state.commit_proposed_state(prospective).unwrap();

        assert_eq!(state.get_redirect_rules(0), vec![rule]);
        assert_eq!(state.recompute_state_hash(), prospective);
    }

    #[test]
    fn the_preparation_canary_is_staged_and_published_by_the_commit() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);

        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetPreparationCanary(
                SetPreparationCanaryArguments {
                    canary: ByteBuf::from(vec![3u8; 32]),
                },
            )],
            &ctx,
        );

        assert_eq!(state.preparation_canary(), [0u8; 32], "staged, not live");
        state.commit_proposed_state(staged_hash(&state)).unwrap();
        assert_eq!(state.preparation_canary(), [3u8; 32]);
    }

    #[test]
    fn governance_cannot_be_changed_while_a_batch_is_prepared() {
        let mut state = State::default();
        let ctx = mock_system_context();
        enable(&mut state);

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec![b"x"]),
            ],
        );

        let err = state.set_governance_approver(None).unwrap_err();
        assert!(err.contains("prepared batch is pending"), "{err}");

        state.discard_proposed_state();
        state.set_governance_approver(None).unwrap();
        assert_eq!(state.governance_approver(), None);
    }

    /// Turning governance off restores ordinary publish-on-sync behaviour, so an
    /// SNS can hand a canister back without leaving it wedged.
    /// Flipping the switch mid-sync must not change what the *running* sync
    /// does. A sync's mode is fixed when `start_sync` does or doesn't open a
    /// prepared batch; if it were read from the setting instead, the operations
    /// after the flip would write into an overlay with no batch to stage them,
    /// stranding metadata and leaking the content they allocated.
    #[test]
    fn enabling_governance_mid_sync_does_not_hijack_it() {
        let mut state = State::default();
        let ctx = mock_system_context();

        let session_id = start_session(&mut state, &ctx);
        let mut operations = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
            session_id,
        );

        // The switch flips while the sync is mid-flight.
        enable(&mut state);

        // The running sync still publishes, as it was authorized to when it
        // started, and finalizes into a real cached hash.
        operations.push(Operation::SetAssetHeaders(SetAssetHeadersArguments {
            key: "/index.html".to_string(),
            headers: vec![("x-late".to_string(), "1".to_string())],
        }));
        execute_all(&mut state, session_id, operations, &ctx);

        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
        assert_ne!(state.cached_state_hash(), [0u8; 32]);
        assert_eq!(state.recompute_state_hash(), state.cached_state_hash());
        assert!(
            matches!(state.proposed_state(), ProposedState::None),
            "the sync left no half-staged batch behind"
        );

        // And governance takes effect from the next sync, cleanly.
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v2"]),
            ],
        );
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
        let prospective = staged_hash(&state);
        state.commit_proposed_state(prospective).unwrap();
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v2"[..]));
    }

    /// Discarding while a prepare is still uploading must end that sync too,
    /// so its remaining operations can't write into an overlay that no longer
    /// has a batch behind it.
    #[test]
    fn discarding_mid_prepare_ends_the_sync() {
        let mut state = State::default();
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"v1"]),
            ],
        );
        let live_hash = state.cached_state_hash();
        enable(&mut state);

        let session_id = start_session(&mut state, &ctx);
        let operations = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/late.html", "text/html").with_encoding("identity", vec![b"x"]),
            ],
            session_id,
        );

        state.discard_proposed_state();

        // The abandoned session is gone, so its queued operations are refused
        // rather than landing in a batch-less overlay.
        let outcome = run_computation_until_completion(|progress| {
            state.execute_operations(
                &ExecuteOperationsArguments {
                    session_id,
                    operations: operations.clone(),
                    is_final: true,
                },
                progress,
                &ctx,
            )
        });
        assert!(outcome.is_err(), "operations must not outlive the discard");

        assert!(matches!(state.proposed_state(), ProposedState::None));
        assert_eq!(state.cached_state_hash(), live_hash);
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"v1"[..]));
    }

    #[test]
    fn disabling_governance_restores_direct_syncs() {
        let mut state = State::default();
        let ctx = mock_system_context();

        enable(&mut state);
        state.set_governance_approver(None).unwrap();

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec![b"hi"]),
            ],
        );
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"hi"[..]));
        assert!(matches!(state.proposed_state(), ProposedState::None));
    }
}

mod upload_asset {
    use super::*;
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments, UploadAssetArguments};

    fn args(key: &str, content_type: &str, content: &[u8]) -> UploadAssetArguments {
        UploadAssetArguments {
            key: key.to_string(),
            content_type: content_type.to_string(),
            headers: vec![],
            content: ByteBuf::from(content.to_vec()),
        }
    }

    /// `upload_asset`: an `upload_assets` of one, exactly as the canister
    /// endpoint forwards it.
    fn upload(
        state: &mut State,
        arg: UploadAssetArguments,
        ctx: &SystemContext,
    ) -> Result<[u8; 32], String> {
        upload_assets(state, vec![arg], ctx)
    }

    fn encodings_of(state: &State, key: &str) -> Vec<Encoding> {
        state
            .get_asset_details(None)
            .into_iter()
            .find(|a| a.key == key)
            .map(|a| a.encodings.into_iter().map(|e| e.encoding).collect())
            .unwrap_or_default()
    }

    #[test]
    fn serves_a_new_asset_certified_and_reports_the_new_hash() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec!["hi"]),
            ],
        );
        let before = state.cached_state_hash();

        const ORIGINS: &[u8] = br#"{"alternativeOrigins":["https://example.com"]}"#;
        let mut arg = args(
            "/.well-known/ii-alternative-origins",
            "application/json",
            ORIGINS,
        );
        arg.headers = vec![("Access-Control-Allow-Origin".into(), "*".into())];
        let hash = upload(&mut state, arg, &ctx).unwrap();

        let response = certified_http_request(
            &state,
            RequestBuilder::get("/.well-known/ii-alternative-origins").build(),
        );
        assert_eq!(response.status_code, 200);
        assert_eq!(response.body.as_ref(), ORIGINS);
        assert_eq!(
            lookup_header(&response, "Access-Control-Allow-Origin"),
            Some("*")
        );
        // The hash covers the new asset, is the one cached, and was hashed by
        // the canister itself (it matches a from-scratch recompute).
        assert_ne!(hash, before);
        assert_eq!(state.cached_state_hash(), hash);
        assert_eq!(state.recompute_state_hash(), hash);
        // The lock is released: an ordinary sync can start straight away.
        start_session(&mut state, &ctx);
    }

    #[test]
    fn replaces_an_existing_asset_and_drops_its_compressed_copies() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/app.js", "text/javascript")
                    .with_header("Cache-Control", "max-age=60")
                    .with_encoding("identity", vec!["old"])
                    .with_encoding("gzip", vec!["old-gz"]),
            ],
        );

        upload(
            &mut state,
            args("/app.js", "application/javascript", b"new"),
            &ctx,
        )
        .unwrap();

        // Compressed bytes of the old content must not survive under the new
        // content, and nothing from the old asset carries over.
        assert_eq!(encodings_of(&state, "/app.js"), vec![Encoding::Identity]);
        let details = state.get_asset_details(None);
        assert_eq!(details[0].content_type, "application/javascript");
        assert!(details[0].headers.is_empty());
        let response = certified_http_request(
            &state,
            RequestBuilder::get("/app.js")
                .with_header("Accept-Encoding", "gzip")
                .build(),
        );
        assert_eq!(response.body.as_ref(), b"new");
    }

    #[test]
    fn an_uploaded_404_page_is_served_by_the_catchall_rule() {
        // The catch-all certifies its target's body into the rule's own tree
        // entry, so replacing the target must re-certify the rule too.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/404.html", "text/html")
                    .with_encoding("identity", vec!["branded"]),
            ],
        );
        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules: vec![RedirectRule {
                    from: RulePattern::Subtree("/".into()),
                    to: "/404.html".into(),
                    status: 404,
                    headers: vec![],
                }],
            })],
            &ctx,
        );

        upload(&mut state, args("/404.html", "text/html", b"custom"), &ctx).unwrap();

        let response = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(response.status_code, 404);
        assert_eq!(response.body.as_ref(), b"custom");

        // An error page is served only from a single chunk, so a page too big
        // for one is refused rather than silently replaced by the built-in 404.
        let big = vec![b'x'; wire_types::MAX_CHUNK_SIZE + 1];
        let err = upload(&mut state, args("/404.html", "text/html", &big), &ctx).unwrap_err();
        assert!(err.contains("error page"), "got: {err}");
        let response = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(response.body.as_ref(), b"custom");
    }

    #[test]
    fn refused_while_a_sync_is_in_progress_even_the_callers_own() {
        let mut state = State::default();
        let ctx = mock_system_context();
        start_session(&mut state, &ctx);

        let err = upload(&mut state, args("/a.txt", "text/plain", b"a"), &ctx).unwrap_err();
        assert!(err.contains("in progress"), "got: {err}");
        assert_eq!(state.get_asset_details(None), vec![]);
    }

    #[test]
    fn takes_over_a_stale_sync() {
        let mut state = State::default();
        let ctx = mock_system_context();
        start_session(&mut state, &ctx);

        let later = SystemContext {
            current_timestamp_ns: ctx.current_timestamp_ns + SYNC_IDLE_TIMEOUT_NANOS,
        };
        upload(&mut state, args("/a.txt", "text/plain", b"a"), &later).unwrap();
        assert_eq!(encodings_of(&state, "/a.txt"), vec![Encoding::Identity]);
    }

    #[test]
    fn refused_in_by_proposal_mode() {
        let mut state = State::default();
        let ctx = mock_system_context();
        state
            .set_governance_approver(Some(
                Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap(),
            ))
            .unwrap();

        let err = upload(&mut state, args("/a.txt", "text/plain", b"a"), &ctx).unwrap_err();
        assert!(err.contains("by-proposal"), "got: {err}");
        // Refused before taking the lock, so a deploy is not blocked by it.
        assert!(matches!(
            state.start_sync(some_principal(), &ctx),
            StartSyncResult::Started { .. }
        ));
    }

    /// A batch replaces an existing asset (compressed copies included), adds
    /// new ones and stores a multi-chunk one, all before the first yield point.
    ///
    /// The driver yields between `execute_operations` steps, and a yield commits
    /// what has been applied so far. So by the time `apply_upload_operations`
    /// returns, the whole batch must be served and certified, with only the
    /// state-hash recompute, which no visitor can observe, left to resume.
    #[test]
    fn a_batch_is_fully_applied_before_the_first_yield_point() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/app.js", "text/javascript")
                    .with_encoding("identity", vec!["old"])
                    .with_encoding("gzip", vec!["old-gz"]),
            ],
        );
        let big = vec![b'x'; wire_types::MAX_CHUNK_SIZE + 1];
        let assets: Vec<_> = (0..50)
            .map(|i| args(&format!("/f{i}.txt"), "text/plain", b"x"))
            .chain([
                args("/app.js", "text/javascript", b"new"),
                args("/big.bin", "application/octet-stream", &big),
            ])
            .collect();

        let call = state
            .begin_upload_assets(some_principal(), assets, Vec::new(), &ctx)
            .unwrap();
        // Staging alone serves nothing new.
        assert_eq!(body_of(&state, "/app.js").as_deref(), Some(&b"old"[..]));
        assert_eq!(body_of(&state, "/f0.txt"), None);

        let hashing = state.apply_upload_operations(&call, &ctx).unwrap();

        assert!(
            matches!(hashing, ExecuteOperationsProgress::HashingState { .. }),
            "no operation may be left for a later message; got {hashing:?}"
        );
        assert_eq!(body_of(&state, "/app.js").as_deref(), Some(&b"new"[..]));
        for i in 0..50 {
            let key = format!("/f{i}.txt");
            assert_eq!(body_of(&state, &key).as_deref(), Some(&b"x"[..]));
        }
        // `/big.bin` spans two chunks, so it is streamed rather than served in
        // one response; its stored encoding is what shows it landed.
        for key in ["/app.js", "/big.bin", "/f0.txt"] {
            assert_eq!(encodings_of(&state, key), vec![Encoding::Identity]);
        }

        // Resuming only hashes: it reports the hash and releases the lock.
        let hash = run_computation_from(hashing, |progress| {
            state.execute_operations(&call, progress, &ctx)
        })
        .unwrap()
        .unwrap();
        assert_eq!(state.cached_state_hash(), hash);
        assert_eq!(state.recompute_state_hash(), hash);
        start_session(&mut state, &ctx);
    }

    #[test]
    fn one_invalid_asset_rejects_the_whole_batch() {
        let mut state = State::default();
        let ctx = mock_system_context();

        let err = upload_assets(
            &mut state,
            vec![
                args("/a.txt", "text/plain", b"a"),
                args("b.txt", "text/plain", b"b"),
            ],
            &ctx,
        )
        .unwrap_err();
        assert!(err.contains("must start with '/'"), "got: {err}");
        // Nothing was written and the lock was never taken.
        assert_eq!(state.get_asset_details(None), vec![]);
        start_session(&mut state, &ctx);
    }

    #[test]
    fn rejects_a_key_listed_twice() {
        let mut state = State::default();
        let ctx = mock_system_context();

        let err = upload_assets(
            &mut state,
            vec![
                args("/a.txt", "text/plain", b"first"),
                args("/a.txt", "text/plain", b"second"),
            ],
            &ctx,
        )
        .unwrap_err();
        assert!(err.contains("more than once"), "got: {err}");
        assert_eq!(state.get_asset_details(None), vec![]);
        start_session(&mut state, &ctx);
    }

    /// An empty batch writes nothing; like any finalized sync it still reports
    /// the hash and releases the lock.
    #[test]
    fn an_empty_batch_changes_nothing() {
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html").with_encoding("identity", vec!["hi"]),
            ],
        );
        let before = state.cached_state_hash();

        let hash = upload_assets(&mut state, vec![], &ctx).unwrap();

        assert_eq!(hash, before);
        assert_eq!(body_of(&state, "/index.html").as_deref(), Some(&b"hi"[..]));
        start_session(&mut state, &ctx);
    }
}

/// The sync path certifies redirect rules at the end of each `execute_operations`
/// call, staged one rule per step and limited to the rules the call made stale.
/// A site with thousands of HTML pages synthesises thousands of rules, whose
/// certification can't fit in one message, so neither replacing the rule list
/// nor changing a single asset may rebuild every rule in one step.
mod rule_rebuild {
    use super::*;
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};

    /// Runs one `execute_operations` call to completion and returns how many of
    /// its steps were spent rebuilding redirect rules.
    fn run_counting_rule_steps(
        state: &mut State,
        session_id: SessionId,
        operations: Vec<Operation>,
        is_final: bool,
    ) -> usize {
        let args = ExecuteOperationsArguments {
            session_id,
            operations,
            is_final,
        };
        let (progress, rule_steps) = drive(
            state,
            &args,
            ExecuteOperationsProgress::Starting,
            usize::MAX,
        );
        assert!(progress.is_none());
        rule_steps
    }

    /// Steps one `execute_operations` call from `progress` until it is done
    /// (`None`), or is about to re-certify having already spent
    /// `max_rule_steps` steps doing so (the progress to resume from), returning
    /// that and the re-certification steps taken. Only a step that does work
    /// counts — not the one finding nothing left.
    fn drive(
        state: &mut State,
        args: &ExecuteOperationsArguments,
        mut progress: ExecuteOperationsProgress,
        max_rule_steps: usize,
    ) -> (Option<ExecuteOperationsProgress>, usize) {
        let ctx = mock_system_context();
        let mut rule_steps = 0;
        loop {
            let recertifying = matches!(progress, ExecuteOperationsProgress::Recertifying);
            if recertifying && rule_steps >= max_rule_steps {
                return (Some(progress), rule_steps);
            }
            progress = match state.execute_operations(args, progress, &ctx) {
                ComputationStatus::Done(_) => return (None, rule_steps),
                ComputationStatus::InProgress(p) => p,
                ComputationStatus::Error(e) => panic!("execute_operations failed: {e}"),
            };
            if recertifying && matches!(progress, ExecuteOperationsProgress::Recertifying) {
                rule_steps += 1;
            }
        }
    }

    /// Re-uploads pages `range` with an edited body, as one call's operations.
    fn edit_pages(
        state: &mut State,
        session_id: SessionId,
        range: std::ops::Range<usize>,
    ) -> Vec<Operation> {
        assemble_create_assets_and_set_contents_operations(
            state,
            &mock_system_context(),
            range
                .map(|i| {
                    AssetBuilder::new(page(i), "text/html")
                        .with_encoding("identity", vec![format!("page {i}, edited")])
                })
                .collect(),
            session_id,
        )
    }

    fn assert_pages_served(state: &State, n: usize, edited: std::ops::Range<usize>) {
        for i in 0..n {
            let body = if edited.contains(&i) {
                format!("page {i}, edited")
            } else {
                format!("page {i}")
            };
            assert_page_served(state, i, &body);
        }
    }

    fn page(i: usize) -> String {
        format!("/page{i}.html")
    }

    /// `n` HTML pages plus, per page, a `200` rewrite from its clean URL and a
    /// `307` from its `.html` form — the shape `html_handling` synthesises.
    fn seed_pages(state: &mut State, n: usize) {
        let ctx = mock_system_context();
        create_assets(
            state,
            &ctx,
            (0..n)
                .map(|i| {
                    AssetBuilder::new(page(i), "text/html")
                        .with_encoding("identity", vec![format!("page {i}")])
                })
                .collect(),
        );
        let rules = (0..n)
            .flat_map(|i| {
                [
                    RedirectRule {
                        from: RulePattern::Exact(format!("/page{i}")),
                        to: page(i),
                        status: 200,
                        headers: vec![],
                    },
                    RedirectRule {
                        from: RulePattern::Exact(format!("/page{i}/")),
                        to: format!("/page{i}"),
                        status: 307,
                        headers: vec![],
                    },
                ]
            })
            .collect();
        let session_id = start_session(state, &ctx);
        let steps = run_counting_rule_steps(
            state,
            session_id,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules,
            })],
            true,
        );
        // Every one of the 2n rules is built in a step of its own.
        assert!(
            steps > 2 * n,
            "replacing {} rules took only {steps} rebuild steps",
            2 * n
        );
    }

    fn assert_page_served(state: &State, i: usize, body: &str) {
        let r = certified_http_request(state, RequestBuilder::get(format!("/page{i}")).build());
        assert_eq!(r.status_code, 200);
        assert_eq!(r.body.as_ref(), body.as_bytes());
        let r = certified_http_request(state, RequestBuilder::get(format!("/page{i}/")).build());
        assert_eq!(r.status_code, 307);
    }

    #[test]
    fn replacing_the_rules_certifies_them_one_per_step() {
        let mut state = State::default();
        seed_pages(&mut state, 20);
        for i in 0..20 {
            assert_page_served(&state, i, &format!("page {i}"));
        }
    }

    #[test]
    fn an_asset_change_rebuilds_only_the_rules_depending_on_it() {
        const N: usize = 50;
        let mut state = State::default();
        seed_pages(&mut state, N);

        // Re-upload one page: only its own `200` rewrite depends on it.
        let ctx = mock_system_context();
        let session_id = start_session(&mut state, &ctx);
        let ops = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new(page(7), "text/html")
                    .with_encoding("identity", vec!["page 7, edited"]),
            ],
            session_id,
        );
        let steps = run_counting_rule_steps(&mut state, session_id, ops, true);
        assert!(
            steps < 10,
            "changing one page rebuilt {steps} rule steps (of {} rules)",
            2 * N
        );

        assert_page_served(&state, 7, "page 7, edited");
        for i in [0, 6, 8, N - 1] {
            assert_page_served(&state, i, &format!("page {i}"));
        }
    }

    #[test]
    fn a_call_touching_no_rule_dependency_rebuilds_nothing() {
        let mut state = State::default();
        seed_pages(&mut state, 10);

        let ctx = mock_system_context();
        let session_id = start_session(&mut state, &ctx);
        let ops = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/style.css", "text/css").with_encoding("identity", vec!["a{}"]),
            ],
            session_id,
        );
        assert_eq!(
            run_counting_rule_steps(&mut state, session_id, ops, true),
            0
        );
        assert_page_served(&state, 3, "page 3");
    }

    #[test]
    fn an_asset_created_at_a_rule_source_shadows_it_and_deleting_it_restores_it() {
        let mut state = State::default();
        seed_pages(&mut state, 5);
        let ctx = mock_system_context();

        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/page2", "text/plain").with_encoding("identity", vec!["raw"])],
        );
        let r = certified_http_request(&state, RequestBuilder::get("/page2").build());
        assert_eq!(r.body.as_ref(), b"raw");

        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::DeleteAsset(DeleteAssetArguments {
                key: "/page2".into(),
            })],
            &ctx,
        );
        assert_page_served(&state, 2, "page 2");
    }

    #[test]
    fn deleting_the_root_rule_target_restores_the_builtin_404() {
        // A root `/*` rule shares `<*>` with the built-in 404, so a targeted
        // rebuild of it must hand the slot back when the rule goes inert, and
        // take it again when the target returns.
        let mut state = State::default();
        let ctx = mock_system_context();
        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec!["spa"]),
            ],
        );
        set_root_spa_rule(&mut state, "/index.html");
        let r = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(r.body.as_ref(), b"spa");

        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::DeleteAsset(DeleteAssetArguments {
                key: "/index.html".into(),
            })],
            &ctx,
        );
        let r = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(r.status_code, 404);
        assert_eq!(r.body.as_ref(), b"not found");

        create_assets(
            &mut state,
            &ctx,
            vec![
                AssetBuilder::new("/index.html", "text/html")
                    .with_encoding("identity", vec!["spa 2"]),
            ],
        );
        let r = certified_http_request(&state, RequestBuilder::get("/missing").build());
        assert_eq!(r.status_code, 200);
        assert_eq!(r.body.as_ref(), b"spa 2");
    }

    /// Re-uploads pages `0..4` of `n` and abandons the call a few steps into
    /// the (targeted) rule rebuild that follows.
    fn abandon_a_rebuild(state: &mut State, n: usize) {
        let session_id = start_session(state, &mock_system_context());
        let args = ExecuteOperationsArguments {
            session_id,
            operations: edit_pages(state, session_id, 0..4),
            is_final: true,
        };
        let (progress, _) = drive(state, &args, ExecuteOperationsProgress::Starting, 3);
        assert!(progress.is_some(), "the rebuild finished too soon");
        assert!(state.certification_pending());
        // Nothing half-done is served: every page the call didn't touch still
        // verifies, through its asset and its rules alike.
        for i in 4..n {
            assert_page_served(state, i, &format!("page {i}"));
        }
    }

    #[test]
    fn an_interrupted_rebuild_is_resumed_by_the_next_call() {
        const N: usize = 10;
        let mut state = State::default();
        seed_pages(&mut state, N);
        abandon_a_rebuild(&mut state, N);

        // The owner reclaims and finishes with a call that touches nothing a
        // rule depends on; it picks up the half-done rebuild where it stopped
        // (a full one would build every one of the 2N rules).
        let session_id = start_session(&mut state, &mock_system_context());
        let steps = run_counting_rule_steps(&mut state, session_id, vec![], true);
        assert!(
            steps > 0 && steps < 2 * N,
            "resuming took {steps} rule steps"
        );
        assert!(!state.certification_pending());
        assert_pages_served(&state, N, 0..4);
    }

    #[test]
    fn a_change_during_a_rebuild_replans_it_with_both_changes() {
        const N: usize = 10;
        let mut state = State::default();
        seed_pages(&mut state, N);
        abandon_a_rebuild(&mut state, N);

        // The next call changes an asset no rule depends on. The abandoned plan
        // predates it and was still building (it hadn't touched the tree), so
        // it is dropped and its marks handed back: the fresh plan covers the
        // abandoned one's rules and the new change, and no others.
        let session_id = start_session(&mut state, &mock_system_context());
        let ops = assemble_create_assets_and_set_contents_operations(
            &mut state,
            &mock_system_context(),
            vec![
                AssetBuilder::new("/style.css", "text/css").with_encoding("identity", vec!["a{}"]),
            ],
            session_id,
        );
        // Building the 4 dependent rules and editing their few leaves, against
        // building all 2N rules and certifying their ~3N leaves in full.
        let steps = run_counting_rule_steps(&mut state, session_id, ops, true);
        assert!(
            steps > 0 && steps < 3 * N,
            "replanning took {steps} rule steps"
        );
        assert_pages_served(&state, N, 0..4);
    }

    #[test]
    fn interleaved_calls_of_one_sync_share_the_rebuild() {
        // A client may have several `execute_operations` calls of a sync in
        // flight; their steps interleave across messages. One call's change
        // must neither be lost to another's rebuild finishing, nor leave that
        // rebuild indexing a rule list it shortened.
        const N: usize = 10;
        let mut state = State::default();
        seed_pages(&mut state, N);
        let session_id = start_session(&mut state, &mock_system_context());

        // Call A edits the last pages and gets a few steps into its rebuild.
        let a = ExecuteOperationsArguments {
            session_id,
            operations: edit_pages(&mut state, session_id, N - 4..N),
            is_final: false,
        };
        let (a_progress, _) = drive(&mut state, &a, ExecuteOperationsProgress::Starting, 3);

        // Call B drops the last page's rules (some of A's targets) and edits
        // page 2, stopping just as its own operations are done.
        let mut rules = state.store.redirect_rules().to_vec();
        rules.truncate(2 * (N - 1));
        let mut operations = edit_pages(&mut state, session_id, 2..3);
        operations.push(Operation::SetRedirectRules(SetRedirectRulesArguments {
            rules,
        }));
        let b = ExecuteOperationsArguments {
            session_id,
            operations,
            is_final: false,
        };
        let (b_progress, _) = drive(&mut state, &b, ExecuteOperationsProgress::Starting, 0);

        // A resumes and finishes first, then B.
        assert!(
            drive(&mut state, &a, a_progress.unwrap(), usize::MAX)
                .0
                .is_none()
        );
        assert!(
            drive(&mut state, &b, b_progress.unwrap(), usize::MAX)
                .0
                .is_none()
        );

        assert!(!state.certification_pending());
        for i in 0..N - 1 {
            let edited = i >= N - 4 || i == 2;
            let body = if edited {
                format!("page {i}, edited")
            } else {
                format!("page {i}")
            };
            assert_page_served(&state, i, &body);
        }
        let r = certified_http_request(
            &state,
            RequestBuilder::get(format!("/page{}", N - 1)).build(),
        );
        assert_eq!(r.status_code, 404);
    }

    #[test]
    fn incremental_rebuilds_leave_the_tree_a_full_rebuild_builds() {
        // A rule rebuild edits the tree by difference, so its correctness rests
        // on the entries it tracks matching what is in the tree. Drive the
        // cases that stress that — targeted rebuilds, an asset clobbering and
        // releasing a rule's slot, the root `<*>` changing hands, a shortened
        // rule list, protection siblings coming and going, an abandoned
        // rebuild — and check the result against an upgrade's from-scratch
        // rebuild after each. (Leaves, not root hashes: an `RbTree`'s shape,
        // and so its root hash, depends on the order its keys were inserted.)
        const N: usize = 8;
        let memory = DefaultMemoryImpl::default();
        let mut state = State::new(memory.clone());
        let ctx = mock_system_context();
        let check = |state: &State, stage: &str| {
            assert!(!state.certification_pending(), "{stage}: work left pending");
            let mut fresh = State::new(memory.clone());
            fresh.post_upgrade_rebuild();
            assert!(
                fresh.published_leaves() == state.published_leaves(),
                "{stage}: the incrementally maintained tree differs from a full rebuild"
            );
        };
        seed_pages(&mut state, N);
        check(&state, "seed");

        let session_id = start_session(&mut state, &ctx);
        let ops = edit_pages(&mut state, session_id, 1..3);
        execute_all(&mut state, session_id, ops, &ctx);
        check(&state, "edit");

        create_assets(
            &mut state,
            &ctx,
            vec![AssetBuilder::new("/page4", "text/plain").with_encoding("identity", vec!["raw"])],
        );
        check(&state, "shadow");
        let session_id = start_session(&mut state, &ctx);
        let mut rules = state.store.redirect_rules().to_vec();
        rules.truncate(2 * (N - 2));
        rules.push(RedirectRule {
            from: RulePattern::Subtree("/".into()),
            to: page(0),
            status: 200,
            headers: vec![],
        });
        execute_all(
            &mut state,
            session_id,
            vec![
                Operation::DeleteAsset(DeleteAssetArguments { key: page(5) }),
                Operation::SetRedirectRules(SetRedirectRulesArguments { rules }),
            ],
            &ctx,
        );
        check(&state, "rules");

        let session = state.enable_protection(some_principal(), "/page3.html".into(), &ctx);
        run_maintenance(&mut state, session);
        check(&state, "enable");
        let session_id = start_session(&mut state, &ctx);
        let ops = edit_pages(&mut state, session_id, 0..1);
        execute_all(&mut state, session_id, ops, &ctx);
        check(&state, "edit-protected");
        // Re-pointed to a path only a rule serves (`/page1/ → 307`): leaving
        // it later clears that whole path, the rule's leaf with it, though the
        // rule itself is unchanged.
        let session = state.enable_protection(some_principal(), "/page1/".into(), &ctx);
        run_maintenance(&mut state, session);
        check(&state, "re-point");
        let session = state.disable_protection(some_principal(), &ctx);
        run_maintenance(&mut state, session);
        check(&state, "disable");

        // Abandoned a few steps into its rebuild, then finished by the next call.
        let session_id = start_session(&mut state, &ctx);
        let args = ExecuteOperationsArguments {
            session_id,
            operations: edit_pages(&mut state, session_id, 2..6),
            is_final: true,
        };
        let (progress, _) = drive(&mut state, &args, ExecuteOperationsProgress::Starting, 3);
        assert!(progress.is_some(), "the rebuild finished too soon");
        let session_id = start_session(&mut state, &ctx);
        execute_all(&mut state, session_id, vec![], &ctx);
        check(&state, "resumed");
    }

    /// Sets a `200` rewrite `/copy → /page0.html` over `seed_pages`, staged
    /// across steps, returning the call and where it stopped: `steps` into its
    /// rebuild, or done (`None`).
    fn rewrite_copy(
        state: &mut State,
        steps: usize,
    ) -> (
        ExecuteOperationsArguments,
        Option<ExecuteOperationsProgress>,
    ) {
        let session_id = start_session(state, &mock_system_context());
        let mut rules = state.store.redirect_rules().to_vec();
        rules.push(RedirectRule {
            from: RulePattern::Exact("/copy".into()),
            to: page(0),
            status: 200,
            headers: vec![],
        });
        let args = ExecuteOperationsArguments {
            session_id,
            operations: vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules,
            })],
            is_final: false,
        };
        let (progress, _) = drive(state, &args, ExecuteOperationsProgress::Starting, steps);
        (args, progress)
    }

    /// Ops creating an asset at `/copy` byte-identical to `/page0.html`, so it
    /// certifies the very leaves the `/copy` rewrite does.
    fn copy_of_page0(state: &mut State, session_id: SessionId) -> Vec<Operation> {
        assemble_create_assets_and_set_contents_operations(
            state,
            &mock_system_context(),
            vec![AssetBuilder::new("/copy", "text/html").with_encoding("identity", vec!["page 0"])],
            session_id,
        )
    }

    #[test]
    fn an_asset_taking_over_an_identical_rewrite_keeps_its_leaves() {
        const N: usize = 3;
        let mut state = State::default();
        seed_pages(&mut state, N);
        let (args, progress) = rewrite_copy(&mut state, usize::MAX);
        assert!(progress.is_none());
        let ops = copy_of_page0(&mut state, args.session_id);
        execute_all(&mut state, args.session_id, ops, &mock_system_context());

        let r = certified_http_request(&state, RequestBuilder::get("/copy").build());
        assert_eq!(r.body.as_ref(), b"page 0");
    }

    #[test]
    fn an_asset_arriving_while_a_rebuild_applies_keeps_its_leaves() {
        // Call A plans the `/copy` rewrite while no asset is there, and is
        // stopped once it is editing the tree. Call B then creates an
        // identical asset at `/copy`; its end-of-call steps finish A's job
        // (which runs on once applying) and then retract the now-shadowed rule.
        const N: usize = 3;
        let mut state = State::default();
        seed_pages(&mut state, N);
        // Past building all 2N + 1 rules and planning: applying.
        let (a, a_progress) = rewrite_copy(&mut state, 2 * N + 2);
        assert!(a_progress.is_some(), "the rebuild finished too soon");

        let ops = copy_of_page0(&mut state, a.session_id);
        let b = ExecuteOperationsArguments {
            session_id: a.session_id,
            operations: ops,
            is_final: false,
        };
        assert!(
            drive(
                &mut state,
                &b,
                ExecuteOperationsProgress::Starting,
                usize::MAX
            )
            .0
            .is_none()
        );
        assert!(
            drive(&mut state, &a, a_progress.unwrap(), usize::MAX)
                .0
                .is_none()
        );

        assert!(!state.certification_pending());
        let r = certified_http_request(&state, RequestBuilder::get("/copy").build());
        assert_eq!(r.body.as_ref(), b"page 0");
        assert_page_served(&state, 0, "page 0");
    }

    #[test]
    fn a_rebuild_keeps_the_sync_lock_alive() {
        // A big rebuild can outlast the idle timeout; each step must touch the
        // session so another principal can't reclaim it mid-rebuild.
        const N: usize = 10;
        let mut state = State::default();
        seed_pages(&mut state, N);
        let session_id = start_session(&mut state, &mock_system_context());
        let args = ExecuteOperationsArguments {
            session_id,
            operations: edit_pages(&mut state, session_id, 0..4),
            is_final: true,
        };
        let (progress, _) = drive(&mut state, &args, ExecuteOperationsProgress::Starting, 1);
        let later = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS - 1,
        };
        let progress = match state.execute_operations(&args, progress.unwrap(), &later) {
            ComputationStatus::InProgress(p) => p,
            other => panic!("expected the rebuild to still be running, got {other:?}"),
        };
        assert!(matches!(progress, ExecuteOperationsProgress::Recertifying));

        // A timeout after the call started, but not after its last step.
        let stranger = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS + 1,
        };
        assert!(matches!(
            state.start_sync(Principal::anonymous(), &stranger),
            StartSyncResult::Busy { .. }
        ));
    }
}

/// Protection toggles and `refresh_env` re-certify every asset and rule, staged
/// across messages under the sync lock, so a large site can toggle at all.
mod maintenance {
    use super::*;
    use wire_types::{RedirectRule, RulePattern, SetRedirectRulesArguments};

    const LOGIN_PAGE: &str = "/login.html";

    /// `n` HTML pages, a login page, and a `200` rewrite per page.
    fn site(n: usize) -> State {
        let mut state = State::default();
        let ctx = mock_system_context();
        let mut assets: Vec<AssetBuilder> = (0..n)
            .map(|i| {
                AssetBuilder::new(format!("/page{i}.html"), "text/html")
                    .with_encoding("identity", vec![format!("page {i}")])
            })
            .collect();
        assets.push(
            AssetBuilder::new(LOGIN_PAGE, "text/html").with_encoding("identity", vec!["login"]),
        );
        create_assets(&mut state, &ctx, assets);
        let rules = (0..n)
            .map(|i| RedirectRule {
                from: RulePattern::Exact(format!("/page{i}")),
                to: format!("/page{i}.html"),
                status: 200,
                headers: vec![],
            })
            .collect();
        let session_id = start_session(&mut state, &ctx);
        execute_all(
            &mut state,
            session_id,
            vec![Operation::SetRedirectRules(SetRedirectRulesArguments {
                rules,
            })],
            &ctx,
        );
        state
    }

    /// Runs a maintenance job, returning how many steps it took.
    fn count_steps(state: &mut State, session: Result<SessionId, String>) -> usize {
        let session_id = session.expect("maintenance job refused");
        let mut steps = 0;
        loop {
            steps += 1;
            match state.maintenance_step(session_id, &mock_system_context()) {
                ComputationStatus::Done(()) => return steps,
                ComputationStatus::InProgress(()) => {}
                ComputationStatus::Error(e) => panic!("maintenance failed: {e}"),
            }
        }
    }

    fn assert_protected(state: &State, i: usize) {
        for url in [format!("/page{i}.html"), format!("/page{i}")] {
            let r = certified_http_request(state, RequestBuilder::get(url).build());
            assert_eq!(r.status_code, 307);
            assert_eq!(lookup_header(&r, "location"), Some(LOGIN_PAGE));
        }
    }

    fn assert_public(state: &State, i: usize) {
        for url in [format!("/page{i}.html"), format!("/page{i}")] {
            let r = certified_http_request(state, RequestBuilder::get(url).build());
            assert_eq!(r.status_code, 200);
            assert_eq!(r.body.as_ref(), format!("page {i}").as_bytes());
        }
    }

    #[test]
    fn toggling_protection_recertifies_one_asset_or_rule_per_step() {
        const N: usize = 20;
        let mut state = site(N);

        let session =
            state.enable_protection(some_principal(), LOGIN_PAGE.into(), &mock_system_context());
        let steps = count_steps(&mut state, session);
        // Every one of the N + 1 assets, then every one of the N rules.
        assert!(steps > 2 * N, "enabling protection took only {steps} steps");
        for i in [0, N / 2, N - 1] {
            assert_protected(&state, i);
        }

        let session = state.disable_protection(some_principal(), &mock_system_context());
        assert!(count_steps(&mut state, session) > 2 * N);
        for i in [0, N / 2, N - 1] {
            assert_public(&state, i);
        }
    }

    #[test]
    fn refresh_env_recertifies_one_asset_or_rule_per_step() {
        const N: usize = 20;
        let mut state = site(N);
        let env = crate::runtime::CanisterEnv {
            root_key: vec![1, 2, 3],
            public_vars: [("PUBLIC_X".to_string(), "1".to_string())].into(),
        };
        let session = state.refresh_env(some_principal(), &env, &mock_system_context());
        assert!(count_steps(&mut state, session) > 2 * N);
        // Through a rule, and an HTML asset no rule points at.
        for url in ["/page3", LOGIN_PAGE] {
            let r = certified_http_request(&state, RequestBuilder::get(url).build());
            assert!(lookup_header(&r, "set-cookie").is_some_and(|c| c.starts_with("ic_env=")));
        }
    }

    #[test]
    fn a_toggle_is_refused_while_a_sync_is_in_progress() {
        let mut state = site(2);
        let ctx = mock_system_context();
        start_session(&mut state, &ctx);
        let err = state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap_err();
        assert!(err.contains("in progress"), "got: {err}");
        let env = crate::runtime::CanisterEnv {
            root_key: vec![1, 2, 3],
            public_vars: Default::default(),
        };
        assert!(state.refresh_env(some_principal(), &env, &ctx).is_err());
        // Nothing changed.
        assert_eq!(state.check_protection_status(), ProtectionStatus::Disabled);
    }

    #[test]
    fn a_sync_is_refused_while_a_toggle_is_in_progress() {
        let mut state = site(2);
        let ctx = mock_system_context();
        let session_id = state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap();
        // Not even the job's own caller may start a sync until it finishes.
        assert!(matches!(
            state.start_sync(some_principal(), &ctx),
            StartSyncResult::Busy { .. }
        ));
        assert!(state.disable_protection(some_principal(), &ctx).is_err());

        run_maintenance(&mut state, Ok(session_id));
        start_session(&mut state, &ctx);
    }

    #[test]
    fn a_toggle_takes_effect_only_once_every_step_is_done() {
        // Mid-toggle the working tree holds responses for both settings — public
        // rule aliases until the rule pass replaces them — so none of it may be
        // served: the site stays public, and verifiable, until the last step.
        const N: usize = 5;
        let mut state = site(N);
        let ctx = mock_system_context();
        let session_id = state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap();
        // A token issued mid-toggle is kept, and redeemable once it publishes.
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();
        let mut steps = 0;
        loop {
            for i in [0, N - 1] {
                assert_public(&state, i);
            }
            match state.maintenance_step(session_id, &ctx) {
                ComputationStatus::InProgress(()) => steps += 1,
                ComputationStatus::Done(()) => break,
                ComputationStatus::Error(e) => panic!("maintenance failed: {e}"),
            }
        }
        assert!(steps > 2 * N, "the toggle took only {steps} steps");
        for i in 0..N {
            assert_protected(&state, i);
        }
        let redeem = certified_http_request(
            &state,
            RequestBuilder::post(LOGIN_PAGE)
                .with_body("token=secret")
                .build(),
        );
        assert_eq!(redeem.status_code, 302);
    }

    #[test]
    fn an_interrupted_toggle_is_finished_by_the_next_sync() {
        const N: usize = 10;
        let mut state = site(N);
        let ctx = mock_system_context();
        let session_id = state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap();
        // Die a few assets in.
        for _ in 0..4 {
            match state.maintenance_step(session_id, &ctx) {
                ComputationStatus::InProgress(()) => {}
                other => panic!("expected the job to still be running, got {other:?}"),
            }
        }

        // The half-certified tree is never served: the site stays public.
        assert!(state.certification_pending());
        for i in 0..N {
            assert_public(&state, i);
        }

        // Once the lock goes stale, a sync takes it over and finishes the job.
        let later = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS,
        };
        let session_id = match state.start_sync(Principal::anonymous(), &later) {
            StartSyncResult::Started { session_id } => session_id,
            other => panic!("expected the stale lock to be reclaimed, got {other:?}"),
        };
        execute_all(&mut state, session_id, vec![], &later);
        assert!(!state.certification_pending());
        for i in 0..N {
            assert_protected(&state, i);
        }
    }

    #[test]
    fn a_token_issued_mid_job_redeems_once_its_response_is_published() {
        // On a protected site the live token index admits a new token at once,
        // but its redeem response is certified only when the pending job
        // publishes. Until then the login POST gets the certified 401 — never
        // an unverifiable 302.
        let mut state = site(3);
        let ctx = mock_system_context();
        let session = state.enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx);
        run_maintenance(&mut state, session);
        let env = crate::runtime::CanisterEnv {
            root_key: vec![1, 2, 3],
            public_vars: Default::default(),
        };
        let session = state.refresh_env(some_principal(), &env, &ctx);
        state
            .issue_token("secret".into(), "owner".into(), 3600, TEST_NOW)
            .unwrap();
        let redeem = |state: &State| {
            certified_http_request(
                state,
                RequestBuilder::post(LOGIN_PAGE)
                    .with_body("token=secret")
                    .build(),
            )
            .status_code
        };
        assert_eq!(redeem(&state), 401);
        run_maintenance(&mut state, session);
        assert_eq!(redeem(&state), 302);
    }

    #[test]
    fn a_toggle_names_itself_when_refusing_others() {
        let mut state = site(2);
        let ctx = mock_system_context();
        state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap();
        let err = state
            .disable_protection(some_principal(), &ctx)
            .unwrap_err();
        assert!(err.contains("re-certification by"), "got: {err}");
        let upload = wire_types::UploadAssetArguments {
            key: "/a.txt".into(),
            content_type: "text/plain".into(),
            headers: vec![],
            content: ByteBuf::from(b"a".to_vec()),
        };
        let err = upload_assets(&mut state, vec![upload], &ctx).unwrap_err();
        assert!(err.contains("re-certification by"), "got: {err}");
    }

    #[test]
    fn an_upload_waits_for_an_interrupted_toggle_to_be_finished() {
        // `upload_assets` re-certifies in a single message, so it must not take
        // on a toggle's leftover work: on a large site that alone would trap.
        let mut state = site(5);
        let ctx = mock_system_context();
        let session_id = state
            .enable_protection(some_principal(), LOGIN_PAGE.into(), &ctx)
            .unwrap();
        for _ in 0..4 {
            assert!(matches!(
                state.maintenance_step(session_id, &ctx),
                ComputationStatus::InProgress(())
            ));
        }
        let later = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS,
        };
        let upload = || wire_types::UploadAssetArguments {
            key: "/a.txt".into(),
            content_type: "text/plain".into(),
            headers: vec![],
            content: ByteBuf::from(b"a".to_vec()),
        };
        let err = upload_assets(&mut state, vec![upload()], &later).unwrap_err();
        assert!(err.contains("refresh_env"), "got: {err}");

        let env = crate::runtime::CanisterEnv {
            root_key: vec![1, 2, 3],
            public_vars: Default::default(),
        };
        let session = state.refresh_env(some_principal(), &env, &later);
        run_maintenance(&mut state, session);
        upload_assets(&mut state, vec![upload()], &later).unwrap();
        assert_protected(&state, 0);
    }

    #[test]
    fn an_env_change_at_a_sync_that_never_executes_serves_the_old_cookie() {
        // `start_sync` captures a changed env, marking the HTML assets stale,
        // but the sync ends without an `execute_operations` call (discarded,
        // or its client gone). Serving must not pair the new cookie with the
        // old certificates: it keeps the published cookie until a later sync
        // re-certifies.
        const N: usize = 3;
        let mut state = site(N);
        let ctx = mock_system_context();
        let env = crate::runtime::CanisterEnv {
            root_key: vec![1, 2, 3],
            public_vars: [("PUBLIC_X".to_string(), "1".to_string())].into(),
        };
        start_session(&mut state, &ctx);
        state.capture_env_at_sync_start(&env);
        assert!(state.certification_pending());
        for url in ["/page1", "/page1.html", LOGIN_PAGE] {
            let r = certified_http_request(&state, RequestBuilder::get(url).build());
            assert_eq!(r.status_code, 200, "{url}");
            assert_eq!(lookup_header(&r, "set-cookie"), None, "{url}");
        }

        // The next sync finishes the job, and the new cookie goes out with it.
        let later = SystemContext {
            current_timestamp_ns: TEST_NOW + SYNC_IDLE_TIMEOUT_NANOS,
        };
        let session_id = match state.start_sync(some_principal(), &later) {
            StartSyncResult::Started { session_id } => session_id,
            other => panic!("expected the stale lock to be reclaimed, got {other:?}"),
        };
        execute_all(&mut state, session_id, vec![], &later);
        for url in ["/page1", LOGIN_PAGE] {
            let r = certified_http_request(&state, RequestBuilder::get(url).build());
            assert!(
                lookup_header(&r, "set-cookie").is_some_and(|c| c.starts_with("ic_env=")),
                "{url}"
            );
        }
    }
}

mod config_update {
    use super::*;
    use crate::state::config_update::{
        ALTERNATIVE_ORIGINS_KEY, DERIVATION_ORIGIN_KEY, IC_DOMAINS_KEY, MAX_ALTERNATIVE_ORIGINS,
    };
    use wire_types::{CanisterConfig, ConfigUpdateError, ErrorCode};

    /// This canister, the one receiving the payload in [`update`].
    fn openhr() -> Principal {
        some_principal()
    }

    fn openteam() -> Principal {
        Principal::from_text("rdmx6-jaaaa-aaaaa-aaadq-cai").unwrap()
    }

    fn launchpad() -> Principal {
        Principal::from_text("rrkah-fqaaa-aaaaa-aaaaq-cai").unwrap()
    }

    fn entry(
        name: &str,
        canister_id: Principal,
        domains: &[&str],
        derivation_origin: Option<&str>,
    ) -> (String, CanisterConfig) {
        (
            name.to_string(),
            CanisterConfig {
                canister_id,
                domains: domains.iter().map(|d| d.to_string()).collect(),
                derivation_origin: derivation_origin.map(str::to_string),
            },
        )
    }

    /// Asserts that `result` was refused with `code`, and returns the message.
    #[track_caller]
    fn refused<T: std::fmt::Debug>(
        result: Result<T, ConfigUpdateError>,
        code: ErrorCode,
    ) -> String {
        let err = result.unwrap_err();
        assert_eq!(err.code, code.as_str(), "{}", err.message);
        err.message
    }

    /// `launchpad` serves `example.com`, the derivation origin of both itself
    /// and `openhr`; `openteam` has none.
    fn group() -> Vec<(String, CanisterConfig)> {
        vec![
            entry(
                "launchpad",
                launchpad(),
                &["example.com", "www.example.com"],
                Some("example.com"),
            ),
            entry("openhr", openhr(), &["hr.example.com"], Some("example.com")),
            entry("openteam", openteam(), &["team.example.com"], None),
        ]
    }

    /// `n` distinct, valid domain names.
    fn distinct_domains(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("d{i}.example")).collect()
    }

    /// What `canister_id` would write for `config`.
    #[derive(Debug)]
    struct Files {
        alternative_origins: String,
        ic_domains: String,
        /// `None` when the file is deleted.
        derivation_origin: Option<String>,
    }

    fn files(
        canister_id: Principal,
        config: &[(String, CanisterConfig)],
    ) -> Result<Files, ConfigUpdateError> {
        let write = State::config_update_write(canister_id, config)?;
        let text = |key: &str| {
            write
                .uploads
                .iter()
                .find(|u| u.key == key)
                .map(|u| String::from_utf8(u.content.to_vec()).unwrap())
        };
        let derivation_origin = text(DERIVATION_ORIGIN_KEY);
        // Written or deleted, never both, never neither.
        assert_eq!(
            write.deletions,
            if derivation_origin.is_some() {
                vec![]
            } else {
                vec![DERIVATION_ORIGIN_KEY.to_string()]
            }
        );
        Ok(Files {
            alternative_origins: text(ALTERNATIVE_ORIGINS_KEY).unwrap(),
            ic_domains: text(IC_DOMAINS_KEY).unwrap(),
            derivation_origin,
        })
    }

    /// The JSON an `ii-alternative-origins` file holds for `origins`.
    fn list(origins: &[&str]) -> String {
        let quoted: Vec<String> = origins.iter().map(|o| format!("\"{o}\"")).collect();
        format!("{{\"alternativeOrigins\":[{}]}}", quoted.join(","))
    }

    /// Drives `on_config_update` the way the canister does, as `openhr`.
    fn update(
        state: &mut State,
        config: &[(String, CanisterConfig)],
        ctx: &SystemContext,
    ) -> Result<[u8; 32], ConfigUpdateError> {
        let write = State::config_update_write(openhr(), config)?;
        let call =
            state.begin_upload_assets(some_principal(), write.uploads, write.deletions, ctx)?;
        let hashing = state.apply_upload_operations(&call, ctx).unwrap();
        let hash = run_computation_from(hashing, |progress| {
            state.execute_operations(&call, progress, ctx)
        })
        .unwrap();
        Ok(hash.expect("an upload is a final call, so it returns the hash"))
    }

    /// The body served at `key`, or `None` if nothing is.
    fn served(state: &State, key: &str) -> Option<String> {
        let response = certified_http_request(state, RequestBuilder::get(key).build());
        match response.status_code {
            200 => Some(String::from_utf8(response.body.to_vec()).unwrap()),
            404 => None,
            status => panic!("{key}: unexpected status {status}"),
        }
    }

    #[test]
    fn the_canister_serving_a_derivation_origin_lists_who_points_at_it() {
        let config = group();

        let launchpad = files(launchpad(), &config).unwrap();
        assert_eq!(launchpad.ic_domains, "example.com\nwww.example.com\n");
        assert_eq!(
            launchpad.derivation_origin.as_deref(),
            Some("https://example.com")
        );
        // Its own domains once, though it points at itself, then openhr's.
        assert_eq!(
            launchpad.alternative_origins,
            list(&[
                "https://example.com",
                "https://www.example.com",
                "https://hr.example.com"
            ])
        );

        let openhr = files(openhr(), &config).unwrap();
        assert_eq!(openhr.ic_domains, "hr.example.com\n");
        assert_eq!(
            openhr.derivation_origin.as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            openhr.alternative_origins,
            list(&["https://hr.example.com"])
        );

        let openteam = files(openteam(), &config).unwrap();
        assert_eq!(openteam.ic_domains, "team.example.com\n");
        assert_eq!(openteam.derivation_origin, None);
        assert_eq!(
            openteam.alternative_origins,
            list(&["https://team.example.com"])
        );
    }

    #[test]
    fn any_canister_can_serve_a_derivation_origin() {
        let mut config = group();
        config[2].1.derivation_origin = Some("hr.example.com".to_string());

        let openhr = files(openhr(), &config).unwrap();
        assert_eq!(
            openhr.alternative_origins,
            list(&["https://hr.example.com", "https://team.example.com"])
        );
        // Pointing at openhr takes nothing from launchpad's list but openteam.
        let launchpad = files(launchpad(), &config).unwrap();
        assert!(
            !launchpad.alternative_origins.contains("team"),
            "{}",
            launchpad.alternative_origins
        );
    }

    #[test]
    fn a_derivation_origin_no_canister_serves_is_written_and_listed_nowhere() {
        let mut config = group();
        config[2].1.derivation_origin = Some("elsewhere.example".to_string());

        let team = files(openteam(), &config).unwrap();
        assert_eq!(
            team.derivation_origin.as_deref(),
            Some("https://elsewhere.example")
        );
        for canister_id in [launchpad(), openhr(), openteam()] {
            let files = files(canister_id, &config).unwrap();
            assert!(
                files.alternative_origins.contains("team") == (canister_id == openteam()),
                "{canister_id}: {}",
                files.alternative_origins
            );
        }
    }

    #[test]
    fn no_origin_is_added_that_the_payload_does_not_list() {
        let config = vec![entry("openhr", openhr(), &[], None)];

        let files = files(openhr(), &config).unwrap();
        assert_eq!(files.alternative_origins, list(&[]));
        assert_eq!(files.ic_domains, "");
        assert_eq!(files.derivation_origin, None);
        for canister_id in [launchpad(), openhr(), openteam()] {
            for (name, file) in [
                ("ic-domains", &files.ic_domains),
                ("alternative origins", &files.alternative_origins),
            ] {
                assert!(!file.contains(&canister_id.to_text()), "{name}: {file}");
            }
        }
    }

    #[test]
    fn a_derivation_origin_served_by_two_canisters_is_refused_everywhere() {
        let mut config = group();
        config[2].1.domains.push("Example.com".to_string());

        for canister_id in [launchpad(), openhr(), openteam()] {
            let err = refused(
                files(canister_id, &config),
                ErrorCode::AmbiguousDerivationOrigin,
            );
            assert!(err.contains("more than one canister"), "{err}");
        }
    }

    #[test]
    fn a_domain_on_two_canisters_is_fine_unless_it_is_a_derivation_origin() {
        let mut config = group();
        config[2].1.domains.push("hr.example.com".to_string());

        files(openhr(), &config).unwrap();
    }

    #[test]
    fn a_payload_that_does_not_name_this_canister_is_refused() {
        let config = vec![entry("openteam", openteam(), &["team.example.com"], None)];

        let err = refused(files(openhr(), &config), ErrorCode::NoEntryForCanister);
        assert!(err.contains("no entry for this canister"), "{err}");
    }

    #[test]
    fn a_canister_listed_twice_is_refused() {
        let mut config = group();
        config.push(entry("openteam-again", openteam(), &[], None));

        let err = refused(files(openhr(), &config), ErrorCode::DuplicateCanister);
        assert!(err.contains("listed more than once"), "{err}");
    }

    #[test]
    fn a_name_that_is_not_a_bare_hostname_is_refused_wherever_it_is() {
        for bad in [
            "",
            // The mistakes people make.
            "https://openteam.example",
            "openteam.example/",
            "openteam.example:443",
            "openteam.example ",
            "a b",
            // What would break the files: the JSON, or one name per line.
            "ex\"ample.com",
            "ex\\ample.com",
            "example.com\nevil.com",
            // Not ASCII: a browser reports the punycode form.
            "é.com",
            "under_score.example",
            // Empty labels.
            ".",
            "a..example.com",
            ".example.com",
            "example.com.",
        ] {
            // In another canister's entry: the verdict is the same everywhere.
            let mut in_domains = group();
            in_domains[2].1.domains = vec![bad.to_string()];
            let mut as_origin = group();
            as_origin[2].1.derivation_origin = Some(bad.to_string());

            for config in [in_domains, as_origin] {
                let err = refused(files(openhr(), &config), ErrorCode::InvalidDomain);
                assert!(err.contains("invalid domain name"), "{bad:?}: {err}");
            }
        }
    }

    #[test]
    fn finer_dns_and_url_rules_are_left_to_what_consumes_the_files() {
        let long_label = format!("{}.example", "a".repeat(64));
        let long_name = format!("{}example", "a.".repeat(124));
        let config = vec![entry(
            "openhr",
            openhr(),
            &[
                "my-app.example",
                "4chan.example",
                "xn--bcher-kva.example",
                // Accepted on purpose: none is a mistake anyone makes, and the
                // boundary nodes and Internet Identity refuse them anyway.
                &long_label,
                &long_name,
                "-bad.example.com",
                "192.168.0.1",
                "127.0.0x1",
            ],
            Some("127.0.0x1"),
        )];

        files(openhr(), &config).unwrap();
    }

    #[test]
    fn names_are_written_in_lowercase_and_matched_ignoring_case() {
        let config = vec![
            entry(
                "launchpad",
                launchpad(),
                &["Example.COM"],
                Some("EXAMPLE.com"),
            ),
            entry("openhr", openhr(), &["HR.Example.com"], Some("example.COM")),
        ];

        let launchpad = files(launchpad(), &config).unwrap();
        assert_eq!(launchpad.ic_domains, "example.com\n");
        assert_eq!(
            launchpad.derivation_origin.as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            launchpad.alternative_origins,
            list(&["https://example.com", "https://hr.example.com"])
        );
    }

    #[test]
    fn a_domain_listed_twice_is_written_once_where_it_first_appears() {
        let config = vec![
            entry(
                "launchpad",
                launchpad(),
                &["example.com", "shared.example", "EXAMPLE.com"],
                Some("example.com"),
            ),
            entry(
                "openhr",
                openhr(),
                &["Shared.example", "hr.example.com", "hr.example.com"],
                Some("example.com"),
            ),
        ];

        assert_eq!(
            files(openhr(), &config).unwrap().ic_domains,
            "shared.example\nhr.example.com\n"
        );
        let launchpad = files(launchpad(), &config).unwrap();
        assert_eq!(launchpad.ic_domains, "example.com\nshared.example\n");
        assert_eq!(
            launchpad.alternative_origins,
            list(&[
                "https://example.com",
                "https://shared.example",
                "https://hr.example.com"
            ])
        );
    }

    #[test]
    fn a_hundred_alternative_origins_are_accepted_and_one_more_refused() {
        // launchpad's one domain plus openhr's, on launchpad's list.
        let config = |openhr_domains: usize| {
            let names = distinct_domains(openhr_domains);
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            vec![
                entry(
                    "launchpad",
                    launchpad(),
                    &["example.com"],
                    Some("example.com"),
                ),
                entry("openhr", openhr(), &names, Some("example.com")),
            ]
        };

        // Refused on every canister, not only on the one serving the list.
        for canister_id in [openhr(), launchpad()] {
            files(canister_id, &config(MAX_ALTERNATIVE_ORIGINS - 1)).unwrap();
            let err = refused(
                files(canister_id, &config(MAX_ALTERNATIVE_ORIGINS)),
                ErrorCode::TooManyAlternativeOrigins,
            );
            assert!(err.contains("101 alternative origins"), "{err}");
            assert!(err.contains(&launchpad().to_string()), "{err}");
        }
    }

    #[test]
    fn repeats_count_once_against_the_alternative_origins_limit() {
        let names = distinct_domains(MAX_ALTERNATIVE_ORIGINS);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        // Both canisters list the same hundred names.
        let config = vec![
            entry("launchpad", launchpad(), &names, Some(names[0])),
            entry("openhr", openhr(), &names[1..], Some(names[0])),
        ];

        files(launchpad(), &config).unwrap();
    }

    #[test]
    fn serves_the_files_and_a_later_update_replaces_or_deletes_them() {
        let mut state = State::default();
        let ctx = mock_system_context();

        // First with a derivation origin...
        let hash = update(&mut state, &group(), &ctx).unwrap();
        assert_eq!(state.cached_state_hash(), hash);

        let response =
            certified_http_request(&state, RequestBuilder::get(ALTERNATIVE_ORIGINS_KEY).build());
        assert_eq!(
            lookup_header(&response, "Access-Control-Allow-Origin"),
            Some("*")
        );
        assert_eq!(
            lookup_header(&response, "Content-Type"),
            Some("application/json")
        );
        assert_eq!(
            served(&state, ALTERNATIVE_ORIGINS_KEY).as_deref(),
            Some(list(&["https://hr.example.com"]).as_str())
        );
        assert_eq!(
            served(&state, DERIVATION_ORIGIN_KEY).as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            served(&state, IC_DOMAINS_KEY).as_deref(),
            Some("hr.example.com\n")
        );

        // ...then without one, and serving the group's origin instead.
        let config = vec![
            entry("openhr", openhr(), &["example.com"], None),
            entry(
                "launchpad",
                launchpad(),
                &["l.example"],
                Some("example.com"),
            ),
        ];
        update(&mut state, &config, &ctx).unwrap();

        assert_eq!(served(&state, DERIVATION_ORIGIN_KEY), None);
        assert_eq!(
            served(&state, ALTERNATIVE_ORIGINS_KEY).as_deref(),
            Some(list(&["https://example.com", "https://l.example"]).as_str())
        );
        assert_eq!(
            served(&state, IC_DOMAINS_KEY).as_deref(),
            Some("example.com\n")
        );

        // Deleting a file that is already gone is no error.
        update(&mut state, &config, &ctx).unwrap();
        assert_eq!(served(&state, DERIVATION_ORIGIN_KEY), None);
    }

    #[test]
    fn a_refused_update_leaves_the_existing_files_and_no_session() {
        let mut state = State::default();
        let ctx = mock_system_context();
        update(&mut state, &group(), &ctx).unwrap();
        let hash = state.cached_state_hash();

        let mut bad = group();
        bad[1].1.domains = vec!["not a hostname".to_string()];
        assert!(update(&mut state, &bad, &ctx).is_err());

        assert_eq!(
            served(&state, IC_DOMAINS_KEY).as_deref(),
            Some("hr.example.com\n")
        );
        assert_eq!(state.cached_state_hash(), hash);
        // No lock was taken: an ordinary sync can start straight away.
        start_session(&mut state, &ctx);
    }

    #[test]
    fn an_update_during_a_sync_is_refused_before_anything_changes() {
        let mut state = State::default();
        let ctx = mock_system_context();
        update(&mut state, &group(), &ctx).unwrap();
        start_session(&mut state, &ctx);

        let mut config = group();
        config[1].1.derivation_origin = None;
        let err = refused(update(&mut state, &config, &ctx), ErrorCode::SyncInProgress);

        assert!(err.contains("in progress"), "{err}");
        assert_eq!(
            served(&state, DERIVATION_ORIGIN_KEY).as_deref(),
            Some("https://example.com")
        );
    }

    #[test]
    fn an_update_in_by_proposal_mode_is_refused_with_its_own_code() {
        let mut state = State::default();
        let ctx = mock_system_context();
        state.set_governance_approver(Some(launchpad())).unwrap();

        let err = refused(
            update(&mut state, &group(), &ctx),
            ErrorCode::ByProposalMode,
        );
        assert!(err.contains("by-proposal mode"), "{err}");
    }

    #[test]
    fn a_key_both_uploaded_and_deleted_is_refused() {
        let mut state = State::default();
        let ctx = mock_system_context();
        let write = State::config_update_write(openhr(), &group()).unwrap();
        let key = write.uploads[0].key.clone();

        let err = state
            .begin_upload_assets(some_principal(), write.uploads, vec![key], &ctx)
            .unwrap_err();
        assert!(String::from(err).contains("both uploaded and deleted"));
    }
}
