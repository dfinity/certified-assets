//! Candid wire types for the assets canister interface.
//!
//! These are the Rust shapes of the records and variants in
//! [`certified-assets.did`](../../../certified-assets.did) that cross the wire between
//! the canister (server) and the sync plugin / e2e tests (clients). They live in
//! a single dependency-light crate so the two sides share one definition instead
//! of each hand-maintaining its own copy.
//!
//! Conventions:
//! - `blob` fields use [`serde_bytes::ByteBuf`].
//! - Every type derives the union of what either side needs: `CandidType` (wire
//!   encode/decode), serde `Serialize`/`Deserialize` (the canister persists
//!   [`RedirectRule`] in stable state via CBOR), plus `Clone`/`Debug`/`Eq`.
//!
//! Internal canister types that never cross the wire — `Asset`, `AssetEncoding`,
//! and the stable-state shapes — stay in `canister-core`.

use candid::{CandidType, Principal};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

/// Maximum bytes per stored chunk: the boundary content is split at, by a sync
/// preparing `dir` and by the canister storing an `upload_asset`. **Part of the
/// frozen state-hash contract**: per-chunk hashes depend on it, so a verifier
/// must use a `state-hash-cli` built with this same value. Stays safely under
/// the canister's ~2 MB ingress message limit.
pub const MAX_CHUNK_SIZE: usize = 1_900_000;

mod version;
pub use version::{VERSION, Version};

/// Identifies an in-progress sync. Sequential and monotonic across the
/// canister's whole lifetime, so a session id is never reused — calls carrying
/// a superseded id are cleanly rejected.
pub type SessionId = u64;
pub type ChunkId = u64;

/// The content encodings the canister and sync plugin support. A deliberately
/// small, closed set — see `sync-core`'s `content` module for the
/// simplicity / bandwidth / canister-storage trade-off behind which encodings
/// are produced. Carried as a Candid variant (one byte on the wire) rather than
/// a string, and used directly as the per-encoding map key in the canister's
/// stable state.
///
/// `Identity` is the uncompressed form. It is a real, stored encoding (the
/// fallback body served when nothing else is acceptable), but it is *not* a
/// valid `Content-Encoding` response value — the IANA `identity` token exists
/// only in the `Accept-Encoding` context — so it is never emitted as a header
/// ([`Encoding::header_name`] returns `None`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, CandidType, Serialize, Deserialize,
)]
pub enum Encoding {
    Identity,
    Gzip,
    Brotli,
}

impl Encoding {
    /// Preference order for serving when the client expressed no usable
    /// `Accept-Encoding`: identity first (uncompressed, maximally compatible),
    /// then the compressed forms. Also the order encodings are certified in.
    pub const PREFERENCE_ORDER: [Encoding; 3] =
        [Encoding::Identity, Encoding::Gzip, Encoding::Brotli];

    /// The HTTP coding token for this encoding (`identity` / `gzip` / `br`).
    /// Always a real name, including for identity — use [`Self::header_name`]
    /// when building the `Content-Encoding` response header.
    pub const fn label(self) -> &'static str {
        match self {
            Encoding::Identity => "identity",
            Encoding::Gzip => "gzip",
            Encoding::Brotli => "br",
        }
    }

    /// The `Content-Encoding` response header value, or `None` for identity
    /// (which must not carry the header).
    pub const fn header_name(self) -> Option<&'static str> {
        match self {
            Encoding::Identity => None,
            Encoding::Gzip => Some("gzip"),
            Encoding::Brotli => Some("br"),
        }
    }

    pub const fn is_identity(self) -> bool {
        matches!(self, Encoding::Identity)
    }

    /// Parses a single `Accept-Encoding` / `Content-Encoding` coding token
    /// (case-insensitive), ignoring any `;q=…` parameters. Returns `None` for
    /// codings we don't support.
    pub fn from_token(token: &str) -> Option<Self> {
        let name = token.split(';').next().unwrap_or(token).trim();
        if name.eq_ignore_ascii_case("identity") {
            Some(Encoding::Identity)
        } else if name.eq_ignore_ascii_case("gzip") {
            Some(Encoding::Gzip)
        } else if name.eq_ignore_ascii_case("br") {
            Some(Encoding::Brotli)
        } else {
            None
        }
    }

    /// Parses an `Accept-Encoding` header value into the supported encodings the
    /// client will accept, in the client's listed order. Unsupported codings are
    /// dropped, and a coding with an explicit `q=0` ("not acceptable") is
    /// excluded. The listed order is preserved so callers can honour client
    /// preference before falling back to [`Self::PREFERENCE_ORDER`].
    pub fn parse_accept_encoding(value: &str) -> Vec<Encoding> {
        value
            .split(',')
            .filter_map(|part| {
                let enc = Encoding::from_token(part)?;
                (!token_is_rejected(part)).then_some(enc)
            })
            .collect()
    }
}

/// Whether an `Accept-Encoding` token carries an explicit `q=0`, marking the
/// coding "not acceptable". Other `q` weights are ignored — we honour the
/// client's listed order rather than reordering by weight.
fn token_is_rejected(token: &str) -> bool {
    token.split(';').skip(1).any(|param| {
        let mut kv = param.splitn(2, '=');
        let key = kv.next().unwrap_or("").trim();
        let val = kv.next().unwrap_or("").trim();
        key.eq_ignore_ascii_case("q") && val.parse::<f32>().map(|q| q <= 0.0).unwrap_or(false)
    })
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct CreateAssetArguments {
    pub key: String,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

/// Add or change content for an asset, by content encoding.
///
/// Both hash fields are computed by the client (the sync plugin) and trusted by
/// the canister — it stores them verbatim into the certified tree instead of
/// re-hashing the uploaded bytes. This is safe because certification is verified
/// end-to-end at the HTTP gateway: it recomputes the hash of the bytes it
/// receives and rejects any response that doesn't match the certified hash, so a
/// wrong hash only makes the asset unservable (a self-inflicted, immediately
/// visible deploy error) — it can never serve forged content. Re-hashing on the
/// canister was pure overhead: ~99% of a large asset's commit instructions.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct SetAssetContentArguments {
    pub key: String,
    pub encoding: Encoding,
    pub chunk_ids: Vec<ChunkId>,
    /// SHA-256 of the whole encoding (all chunks concatenated). Certified as the
    /// body hash of the single-chunk 200, and used as the encoding's identity
    /// for sync change-detection.
    pub sha256: ByteBuf,
    /// SHA-256 of each chunk, one entry per `chunk_ids` entry and in the same
    /// order. Certified as the per-chunk body hash of multi-chunk 206 range
    /// responses; ignored for single-chunk encodings (which reuse `sha256`).
    pub chunk_sha256: Vec<ByteBuf>,
}

/// Remove content for an asset, by content encoding.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct UnsetAssetContentArguments {
    pub key: String,
    pub encoding: Encoding,
}

/// Delete an asset.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct DeleteAssetArguments {
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct SetAssetHeadersArguments {
    pub key: String,
    pub headers: Vec<(String, String)>,
}

/// Record the client's compression fingerprint over the assets this sync wrote.
///
/// The canister only stores it; the meaning lives in `asset-prep::canary`. A
/// client emits this after re-preparing *every* asset eagerly, which is what
/// makes the stored value describe the whole asset set rather than part of it.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct SetPreparationCanaryArguments {
    pub canary: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub enum RulePattern {
    /// Matches a single absolute path, e.g. `/old-page`.
    Exact(String),
    /// Matches any URL whose path starts with this prefix. The prefix must end
    /// with `/` so the subtree boundary is unambiguous.
    Subtree(String),
}

/// A single redirect/rewrite/error rule, mirroring one line of a Netlify-style
/// `_redirects` file.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct RedirectRule {
    /// Request-side pattern.
    pub from: RulePattern,
    /// Target. Interpretation depends on `status`:
    /// - 200: absolute asset path (rewrite — serve target's body)
    /// - 3xx: absolute URL or absolute path (sent as `Location`)
    /// - 4xx: absolute asset path to serve as the custom error page
    ///   (e.g. `/404.html`); if the asset doesn't exist the rule stays
    ///   inert and unmatched paths fall through to the canister's
    ///   built-in 404
    pub to: String,
    /// One of 200, 301, 302, 307, 308, 404, 410.
    pub status: u16,
    /// Extra response headers on top of status-intrinsic ones.
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct SetRedirectRulesArguments {
    pub rules: Vec<RedirectRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub enum Operation {
    CreateAsset(CreateAssetArguments),
    SetAssetContent(SetAssetContentArguments),
    UnsetAssetContent(UnsetAssetContentArguments),
    DeleteAsset(DeleteAssetArguments),
    SetAssetHeaders(SetAssetHeadersArguments),
    SetRedirectRules(SetRedirectRulesArguments),
    SetPreparationCanary(SetPreparationCanaryArguments),
}

#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct ExecuteOperationsArguments {
    pub session_id: SessionId,
    pub operations: Vec<Operation>,
    /// Set on the last call of a sync. When all operations have been applied,
    /// the canister finalizes the sync and returns to the "no ongoing sync"
    /// state. Non-final calls keep the session open for further operations.
    pub is_final: bool,
}

/// Result of `start_sync`. `Busy` is a normal, expected outcome — not an error.
///
/// `Busy` is returned only when a *different* caller holds an active (not yet
/// stale) sync: a caller always reclaims their own sync immediately, and any
/// caller reclaims one that has gone stale, so neither path ever yields `Busy`.
/// The only recourse is therefore to wait — until the holder finishes, or its
/// sync goes stale and a retry reclaims it. `owner` and `idle_for_secs` report
/// who holds the lock and for how long.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub enum StartSyncResult {
    Started {
        session_id: SessionId,
    },
    Busy {
        owner: Principal,
        idle_for_secs: u64,
    },
}

/// Stage content chunks under a sync. The plugin moves chunk bytes into
/// `chunks` (owned `ByteBuf`); the canister receives the same shape. Candid
/// copies the bytes into the message buffer on encode either way, so owning
/// here costs nothing over a borrow.
///
/// The call returns the ids the canister assigned to the staged chunks, in the
/// same order as `chunks`. Callers map `result[i]` back to the slot that
/// produced `chunks[i]` purely by position — they never infer ids from a local
/// counter. Because the mapping is positional and self-contained per call, a
/// caller may issue many `upload_chunks` calls concurrently without any global
/// arrival-order agreement between them (see `pack_and_upload_chunks` in
/// `sync-core`).
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct UploadChunksArguments {
    pub session_id: SessionId,
    pub chunks: Vec<ByteBuf>,
}

/// One asset to write outside a sync — the argument of the `upload_asset`
/// endpoint, and the element type of `upload_assets`' vector.
///
/// A deliberate escape hatch, not a deploy path: an asset written this way is
/// not in any project's `dist/`, so the canister's state hash stops being
/// reproducible from source, and the next sync deletes it unless the project's
/// `_preserve` names it. The canister stores `content` as the identity encoding
/// only (no compressed copies) and computes its hash itself.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct UploadAssetArguments {
    pub key: String,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub content: ByteBuf,
}

/// One canister's entry in the map the `on_config_update` endpoint takes.
///
/// The map describes a group of canisters that share one Internet Identity
/// derivation origin, and the same map is sent unchanged to each of them: a
/// receiver finds the entry carrying its own id and reads the others to learn
/// what the group looks like.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct CanisterConfig {
    /// The canister this entry describes.
    pub canister_id: Principal,
    /// Custom domain names the canister is served from, as bare hostnames
    /// (`example.com`, no `https://`). The canister writes them in lowercase.
    pub domains: Vec<String>,
    /// Present on the one canister whose origin every canister in the group
    /// derives Internet Identity principals for. Absent on the others.
    pub derivation_origin: Option<DerivationOrigin>,
}

/// Marks a [`CanisterConfig`] as the group's derivation origin, which is
/// `https://<canister-id>.<domain>`.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct DerivationOrigin {
    /// The domain the canister's id is a subdomain of in the derivation
    /// origin, as a bare hostname (`icp0.io`, no `https://`). Absent means
    /// `icp.net`. The canister writes it in lowercase.
    pub domain: Option<String>,
}

/// What the `on_config_update` endpoint returns: `Err` carries why the update
/// was refused, in which case nothing was written.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub enum ConfigUpdateResult {
    Ok,
    Err(ConfigUpdateError),
}

/// Why an `on_config_update` was refused: a stable code to act on, one of
/// [`ErrorCode`]'s, and a message for people.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct ConfigUpdateError {
    /// `CAC-` and three digits; see [`ErrorCode`].
    pub code: String,
    pub message: String,
}

/// The codes the canister returns in an error, `CAC-` (certified asset
/// canister) and three digits. They are one numbering for the whole canister,
/// not per endpoint, and are text on the wire so that a code added later
/// still decodes for a caller that doesn't know it.
///
/// Once released, a code keeps its meaning for good: a code no longer
/// returned is retired, never reused, and a new one takes the next number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorCode {
    /// Something unexpected; the message says what.
    Unexpected,
    /// No entry of a config update carries the receiving canister's id.
    NoEntryForCanister,
    /// Two entries of a config update carry the same canister id.
    DuplicateCanister,
    /// A domain, or a derivation origin's domain, is not a bare hostname.
    InvalidDomain,
    /// More than one entry of a config update is marked as the derivation
    /// origin.
    MultipleDerivationOrigins,
    /// A derivation origin would have to list more alternative origins than
    /// Internet Identity accepts.
    TooManyAlternativeOrigins,
    /// The canister deploys by proposal, where direct uploads are disabled.
    ByProposalMode,
    /// A sync or another upload is in progress; retry once it finishes.
    SyncInProgress,
}

impl ErrorCode {
    /// Every code, in order.
    pub const ALL: [ErrorCode; 8] = [
        Self::Unexpected,
        Self::NoEntryForCanister,
        Self::DuplicateCanister,
        Self::InvalidDomain,
        Self::MultipleDerivationOrigins,
        Self::TooManyAlternativeOrigins,
        Self::ByProposalMode,
        Self::SyncInProgress,
    ];

    /// The code as it goes on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unexpected => "CAC-000",
            Self::NoEntryForCanister => "CAC-001",
            Self::DuplicateCanister => "CAC-002",
            Self::InvalidDomain => "CAC-003",
            Self::MultipleDerivationOrigins => "CAC-004",
            Self::TooManyAlternativeOrigins => "CAC-005",
            Self::ByProposalMode => "CAC-006",
            Self::SyncInProgress => "CAC-007",
        }
    }
}

/// One encoding of an asset, as the `get_asset_details` query reports it.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct AssetEncodingDetails {
    pub encoding: Encoding,
    pub sha256: ByteBuf,
}

/// An asset as the `get_asset_details` query reports it. `headers` carries the
/// asset's per-asset response headers; the sync diff reads them straight from
/// here, so there is no separate per-asset properties query.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct AssetDetails {
    pub key: String,
    pub encodings: Vec<AssetEncodingDetails>,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

/// The canister's install argument.
///
/// The governance fields can also be set afterwards (`set_governance`,
/// `authorize`), so an ordinary deploy passes nothing and gets the defaults.
/// `stable_memory_bucket_mib` is the exception: it can only be chosen here.
///
/// The governance fields exist for the
/// one situation where "afterwards" never comes: a canister that belongs to an
/// SNS has root as its only controller, and root performs canister management
/// but never relays a method call — so unless configuration arrives *with* the
/// install, it cannot arrive at all.
///
/// That makes this the mechanism behind two things: reinstalling a governed
/// frontend in place — which every breaking release requires, since a *series*
/// bump (a major, `1.x.y` → `2.0.0`) reinstalls and wipes state — and an
/// SNS creating frontend canisters for itself, configured from birth.
///
/// Every field is optional and an absent argument decodes to `None`, so adding
/// it changes nothing for an installer that passes no argument.
#[derive(Clone, Debug, Default, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub struct InitArgs {
    /// The governance approver, as `set_governance` would set it. `None` leaves
    /// by-proposal deploys off.
    pub governance: Option<Principal>,
    /// Principals authorized to sync, as `authorize` would add them. A governed
    /// canister needs at least one from the start: it cannot be deployed to
    /// otherwise, and after handover nobody can add one except the approver.
    pub authorize: Option<Vec<Principal>>,
    /// Size, in MiB, of the buckets in which the canister allocates stable
    /// memory. Each MiB of bucket adds 32 GiB to the canister's stable-memory
    /// ceiling, and an empty canister holds about 14 buckets. `None` means 1 MiB:
    /// 32 GiB, which is plenty for a static site. Accepted range: 1–16.
    ///
    /// Only takes effect when the canister's stable memory is empty, which is
    /// always true on install and reinstall. An upgrade never takes an argument,
    /// so it keeps the size the canister was created with. Changing the size
    /// therefore requires a reinstall and a full re-sync.
    ///
    /// An `int` rather than a `nat16` because a value typed on the command line
    /// as plain `opt 4` is encoded as `int`, and an `opt` field silently decodes
    /// a mismatched type as `null`. With `nat16` the argument would be ignored
    /// unless written `opt (4 : nat16)`.
    pub stable_memory_bucket_mib: Option<candid::Int>,
}

/// What the `proposed_state` query reports under governance mode (by-proposal
/// deploys). `None` covers both "governance mode is off" and "nothing is
/// prepared"; `Preparing` means a sync is still uploading, so there is nothing a
/// proposal could commit yet.
///
/// The two hashes are hex rather than `blob` so the value a voter compares
/// against `state-hash <dist>` is character-for-character what that tool prints.
#[derive(Clone, Debug, PartialEq, Eq, CandidType, Serialize, Deserialize)]
pub enum ProposedState {
    None,
    Preparing {
        owner: Principal,
    },
    Staged {
        /// The principal whose sync prepared this batch.
        owner: Principal,
        /// Hex state hash the batch was prepared against — what the canister
        /// reports now, and what the commit re-checks before applying.
        base_state_hash: String,
        /// Hex state hash committing the batch will produce: the proposal payload.
        prospective_state_hash: String,
        /// Assets the commit will create, replace, or delete.
        changed_assets: u64,
        /// When the batch was staged (nanoseconds).
        prepared_at: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::Encoding::{self, Brotli, Gzip, Identity};

    #[test]
    fn header_name_omits_identity() {
        assert_eq!(Identity.header_name(), None);
        assert_eq!(Gzip.header_name(), Some("gzip"));
        assert_eq!(Brotli.header_name(), Some("br"));
        assert!(Identity.is_identity());
        assert!(!Gzip.is_identity());
    }

    #[test]
    fn label_is_always_a_name() {
        assert_eq!(Identity.label(), "identity");
        assert_eq!(Gzip.label(), "gzip");
        assert_eq!(Brotli.label(), "br");
    }

    #[test]
    fn from_token_is_case_insensitive_and_ignores_params() {
        assert_eq!(Encoding::from_token("gzip"), Some(Gzip));
        assert_eq!(Encoding::from_token("GZIP"), Some(Gzip));
        assert_eq!(Encoding::from_token("br"), Some(Brotli));
        assert_eq!(Encoding::from_token("identity"), Some(Identity));
        assert_eq!(Encoding::from_token("  gzip ; q=0.5 "), Some(Gzip));
        // Unsupported codings.
        assert_eq!(Encoding::from_token("deflate"), None);
        assert_eq!(Encoding::from_token("zstd"), None);
        assert_eq!(Encoding::from_token("*"), None);
    }

    #[test]
    fn parse_accept_encoding_keeps_client_order() {
        assert_eq!(
            Encoding::parse_accept_encoding("br, gzip, identity"),
            vec![Brotli, Gzip, Identity]
        );
        assert_eq!(
            Encoding::parse_accept_encoding("gzip, br"),
            vec![Gzip, Brotli]
        );
    }

    #[test]
    fn parse_accept_encoding_ignores_q_weights_but_drops_q0() {
        // Non-zero weights are kept, in listed order (we don't reorder by q).
        assert_eq!(
            Encoding::parse_accept_encoding("br;q=0.8, gzip;q=1.0"),
            vec![Brotli, Gzip]
        );
        // q=0 means "not acceptable" — the fix for the bug where a weighted
        // token like `gzip;q=1.0` used to match nothing and silently fall back
        // to identity.
        assert_eq!(
            Encoding::parse_accept_encoding("gzip;q=0, br"),
            vec![Brotli]
        );
        assert_eq!(
            Encoding::parse_accept_encoding("gzip;q=0.000"),
            Vec::<Encoding>::new()
        );
    }

    #[test]
    fn parse_accept_encoding_drops_unsupported_and_empty() {
        assert_eq!(
            Encoding::parse_accept_encoding("deflate, zstd, *"),
            Vec::<Encoding>::new()
        );
        assert_eq!(Encoding::parse_accept_encoding(""), Vec::<Encoding>::new());
    }

    #[test]
    fn preference_order_is_identity_first() {
        assert_eq!(Encoding::PREFERENCE_ORDER, [Identity, Gzip, Brotli]);
        // Ord matches declaration order, so it is a valid BTreeMap key ordering.
        assert!(Identity < Gzip && Gzip < Brotli);
    }
}

#[cfg(test)]
mod error_code_tests {
    use super::ErrorCode;
    use std::collections::BTreeSet;

    /// Codes are `CAC-` and three digits, each used once, numbered in order
    /// from `CAC-000` with no gaps. A released code never changes, so a
    /// failure here means one was renumbered or reused.
    #[test]
    fn codes_are_unique_well_formed_and_numbered_in_order() {
        let codes: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        let unique: BTreeSet<&str> = codes.iter().copied().collect();
        assert_eq!(unique.len(), codes.len(), "{codes:?}");
        for (i, code) in codes.iter().enumerate() {
            assert_eq!(*code, format!("CAC-{i:03}"));
        }
    }
}
