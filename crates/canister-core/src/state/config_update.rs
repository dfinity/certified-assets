//! The pure half of the `on_config_update` endpoint: turning the config of a
//! group of canisters into the three well-known files this canister serves
//! about itself. Writing them is an upload, through
//! [`State::begin_upload_assets`].

use super::{State, UploadRefusal};
use candid::Principal;
use serde_bytes::ByteBuf;
use std::collections::BTreeSet;
use wire_types::{CanisterConfig, ConfigUpdateError, ErrorCode, UploadAssetArguments};

/// The JSON list of origins allowed to derive Internet Identity principals
/// against this canister's origin. Internet Identity fetches it from the
/// derivation origin.
pub const ALTERNATIVE_ORIGINS_KEY: &str = "/.well-known/ii-alternative-origins";

/// The origin this canister's frontends derive Internet Identity principals
/// for, on one line. Read by the frontend itself and by agents acting for a
/// signed-in user.
pub const DERIVATION_ORIGIN_KEY: &str = "/.well-known/ii-derivation-origin";

/// The canister's custom domains, one per line, which the boundary nodes read
/// when registering a custom domain.
pub const IC_DOMAINS_KEY: &str = "/.well-known/ic-domains";

/// The most alternative origins Internet Identity accepts in one file.
pub const MAX_ALTERNATIVE_ORIGINS: usize = 100;

fn refusal(code: ErrorCode, message: impl Into<String>) -> ConfigUpdateError {
    ConfigUpdateError {
        code: code.as_str().to_string(),
        message: message.into(),
    }
}

/// Whether `name` looks like a bare hostname: dot-separated labels of ASCII
/// letters, digits and hyphens, none of them empty.
///
/// Deliberately loose. The check is not a security boundary: whoever may call
/// `on_config_update` may write these files with `upload_assets` anyway. It is
/// there to keep the files well-formed (no quote, backslash or newline, so the
/// JSON needs no escaper and `ic-domains` stays one name per line) and to catch
/// the mistakes people make, such as a scheme, port, path or stray space, which
/// would otherwise fail sign-in silently. Finer DNS and URL rules (label and
/// name lengths, hyphen placement, numeric hosts) are left to what consumes the
/// files: a name that breaks them does not resolve, and the boundary nodes and
/// Internet Identity refuse it.
fn is_hostname(name: &str) -> bool {
    name.split('.').all(|label| {
        !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// The code an upload refused before it started is reported with, when it is
/// the write behind an `on_config_update`.
impl From<UploadRefusal> for ConfigUpdateError {
    fn from(upload: UploadRefusal) -> Self {
        let code = match &upload {
            UploadRefusal::ByProposalMode(_) => ErrorCode::ByProposalMode,
            UploadRefusal::SyncInProgress(_) => ErrorCode::SyncInProgress,
            UploadRefusal::Other(_) => ErrorCode::Unexpected,
        };
        refusal(code, upload)
    }
}

/// What an `on_config_update` writes: files to upload, and keys to delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigUpdateWrite {
    pub uploads: Vec<UploadAssetArguments>,
    pub deletions: Vec<String>,
}

impl State {
    /// Builds the write behind the `on_config_update` endpoint: the three
    /// well-known files, derived from `config` as seen by `canister_id`.
    ///
    /// `config` maps a name to each canister of a group. The names are labels
    /// for whoever reads the payload and are not interpreted. The same payload
    /// is sent unchanged to every canister it covers; each finds the entry
    /// carrying its own id. The canister writes only what the payload lists,
    /// adding no origin of its own (not even its `icp.net` one):
    ///
    /// - [`IC_DOMAINS_KEY`]: its own `domains`.
    /// - [`DERIVATION_ORIGIN_KEY`]: `https://` and its own
    ///   `derivation_origin`, or deleted if it has none.
    /// - [`ALTERNATIVE_ORIGINS_KEY`]: `https://` and each of its own `domains`,
    ///   then each domain of every other canister whose `derivation_origin` is
    ///   one of its own `domains`, in payload order. A derivation origin no
    ///   canister in the payload serves is written all the same, and adds to
    ///   no canister's list.
    ///
    /// Every call writes all three, so it replaces whatever an earlier payload
    /// wrote.
    ///
    /// The payload is checked as a whole, not just the part this canister
    /// uses, so that every canister it is sent to reaches the same verdict.
    /// Refused: a payload that does not name this canister, a canister id
    /// listed twice, a name that is not a bare hostname (see
    /// [`is_hostname`], which is also what lets the JSON be written without an
    /// escaper), a derivation origin that more than one canister lists in its
    /// `domains`, and a canister whose list would exceed
    /// [`MAX_ALTERNATIVE_ORIGINS`].
    ///
    /// Every name is written in lowercase: a browser reports its origin in
    /// lowercase, and Internet Identity compares the origins in the list to it
    /// as strings. A name listed more than once, ignoring case, is written
    /// once, where it first appears.
    pub fn config_update_write(
        canister_id: Principal,
        config: &[(String, CanisterConfig)],
    ) -> Result<ConfigUpdateWrite, ConfigUpdateError> {
        let mut ids = BTreeSet::new();
        // The payload with its names lowercased and each canister's domains
        // deduplicated, which is the only form in which it is used from here.
        let mut normalized: Vec<CanisterConfig> = Vec::with_capacity(config.len());
        for (name, entry) in config {
            if !ids.insert(entry.canister_id) {
                return Err(refusal(
                    ErrorCode::DuplicateCanister,
                    format!("canister {} is listed more than once", entry.canister_id),
                ));
            }
            let names = entry.domains.iter().chain(&entry.derivation_origin);
            if let Some(bad) = names.into_iter().find(|n| !is_hostname(n)) {
                return Err(refusal(
                    ErrorCode::InvalidDomain,
                    format!(
                        "invalid domain name {bad:?} for {name:?}: expected a bare \
                         hostname such as \"example.com\" (dot-separated labels of \
                         letters, digits and '-')"
                    ),
                ));
            }
            let mut seen = BTreeSet::new();
            normalized.push(CanisterConfig {
                canister_id: entry.canister_id,
                domains: entry
                    .domains
                    .iter()
                    .map(|d| d.to_ascii_lowercase())
                    .filter(|d| seen.insert(d.clone()))
                    .collect(),
                derivation_origin: entry
                    .derivation_origin
                    .as_ref()
                    .map(|d| d.to_ascii_lowercase()),
            });
        }
        let config = &normalized;

        let Some(me) = config.iter().find(|e| e.canister_id == canister_id) else {
            return Err(refusal(
                ErrorCode::NoEntryForCanister,
                format!("no entry for this canister ({canister_id})"),
            ));
        };

        // Each derivation origin is served by at most one canister, which is
        // the one that lists the domains of whoever points at it.
        for entry in config {
            let Some(origin) = &entry.derivation_origin else {
                continue;
            };
            let servers: Vec<String> = config
                .iter()
                .filter(|e| e.domains.contains(origin))
                .map(|e| e.canister_id.to_text())
                .collect();
            if servers.len() > 1 {
                return Err(refusal(
                    ErrorCode::AmbiguousDerivationOrigin,
                    format!(
                        "derivation origin {origin:?} of {} is listed in the domains \
                         of more than one canister ({}), so which one lists its \
                         alternative origins is ambiguous",
                        entry.canister_id,
                        servers.join(", ")
                    ),
                ));
            }
        }

        // A canister's alternative origins: its own domains, then those of
        // every other canister whose derivation origin it serves.
        let origins_of = |server: &CanisterConfig| -> Vec<String> {
            let pointing = config.iter().filter(|e| {
                e.canister_id != server.canister_id
                    && e.derivation_origin
                        .as_ref()
                        .is_some_and(|o| server.domains.contains(o))
            });
            let mut seen = BTreeSet::new();
            std::iter::once(server)
                .chain(pointing)
                .flat_map(|e| &e.domains)
                .filter(|d| seen.insert(d.as_str()))
                .map(|d| format!("https://{d}"))
                .collect()
        };
        // Checked on every canister, so the verdict is the same everywhere.
        for entry in config {
            let count = origins_of(entry).len();
            if count > MAX_ALTERNATIVE_ORIGINS {
                return Err(refusal(
                    ErrorCode::TooManyAlternativeOrigins,
                    format!(
                        "{} would have to list {count} alternative origins, but \
                         Internet Identity accepts at most {MAX_ALTERNATIVE_ORIGINS}",
                        entry.canister_id
                    ),
                ));
            }
        }

        let quoted: Vec<String> = origins_of(me)
            .iter()
            .map(|origin| format!("\"{origin}\""))
            .collect();
        let alternative_origins = format!("{{\"alternativeOrigins\":[{}]}}", quoted.join(","));
        let ic_domains: String = me.domains.iter().map(|d| format!("{d}\n")).collect();

        let mut uploads = vec![
            UploadAssetArguments {
                key: ALTERNATIVE_ORIGINS_KEY.to_string(),
                content_type: "application/json".to_string(),
                // Internet Identity fetches it from its own origin.
                headers: vec![("Access-Control-Allow-Origin".to_string(), "*".to_string())],
                content: ByteBuf::from(alternative_origins.into_bytes()),
            },
            UploadAssetArguments {
                key: IC_DOMAINS_KEY.to_string(),
                content_type: "text/plain".to_string(),
                headers: Vec::new(),
                content: ByteBuf::from(ic_domains.into_bytes()),
            },
        ];
        let mut deletions = Vec::new();
        match &me.derivation_origin {
            Some(origin) => uploads.push(UploadAssetArguments {
                key: DERIVATION_ORIGIN_KEY.to_string(),
                content_type: "text/plain".to_string(),
                headers: Vec::new(),
                content: ByteBuf::from(format!("https://{origin}").into_bytes()),
            }),
            None => deletions.push(DERIVATION_ORIGIN_KEY.to_string()),
        }
        Ok(ConfigUpdateWrite { uploads, deletions })
    }
}
