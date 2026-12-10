//! The pure half of the `on_config_update` endpoint: turning the config of a
//! group of canisters into the three well-known files this canister serves
//! about itself. Writing them is an ordinary [`State::begin_upload_assets`].

use super::{State, UploadRefusal};
use candid::Principal;
use serde_bytes::ByteBuf;
use std::collections::BTreeSet;
use wire_types::{CanisterConfig, ConfigUpdateError, ConfigUpdateErrorCode, UploadAssetArguments};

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

/// The domain a canister's origin is a subdomain of unless its entry says
/// otherwise.
///
/// Internet Identity derives the same principals for `icp.net`, `icp0.io` and
/// `ic0.app`, but attribute bundles certify `implicit:origin` with the spelling
/// the page sent, and backends compare it to their `frontend_origins` as a
/// string. `icp.net` is the spelling those backends are told to configure by
/// default, so the derivation origin uses it unless the payload names another
/// through [`wire_types::DerivationOrigin::domain`].
const DEFAULT_ORIGIN_DOMAIN: &str = "icp.net";

/// The origin a canister is served from when it has no custom domain:
/// `https://<canister-id>.<domain>`.
fn canister_origin(canister_id: Principal, domain: &str) -> String {
    format!("https://{canister_id}.{domain}")
}

fn refusal(code: ConfigUpdateErrorCode, message: impl Into<String>) -> ConfigUpdateError {
    ConfigUpdateError {
        code,
        message: message.into(),
    }
}

/// Whether `name` is a hostname as DNS accepts one (RFC 1123): at most 253
/// characters, in dot-separated labels of 1 to 63 letters, digits and hyphens
/// that neither start nor end with a hyphen. A name whose last label is a
/// number is refused too (see [`is_numeric_label`]), since a browser reads it
/// as an IPv4 address, not a domain, or rejects it.
///
/// Written out here instead of taken from a crate: the rule is a few lines,
/// and every dependency of the canister is code its controllers have to trust.
fn is_hostname(name: &str) -> bool {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    name.len() <= 253
        && name.split('.').all(label_ok)
        && !name.rsplit('.').next().is_some_and(is_numeric_label)
}

/// Whether a browser reads `label`, as a host's last label, as a number: all
/// decimal digits, or `0x` (any case) followed by hex digits, none included.
/// This is the URL Standard's "ends in a number" check: such a host is parsed
/// as an IPv4 address (`127.0.0x1` becomes `127.0.0.1`) or is no valid URL at
/// all (`app.0xff`), so the origin a browser reports never matches the name.
fn is_numeric_label(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(digits) => digits.chars().all(|c| c.is_ascii_hexdigit()),
        None => !label.is_empty() && label.chars().all(|c| c.is_ascii_digit()),
    }
}

/// The code an upload refused before it started is reported with, when it is
/// the write behind an `on_config_update`.
impl From<UploadRefusal> for ConfigUpdateError {
    fn from(upload: UploadRefusal) -> Self {
        let code = match &upload {
            UploadRefusal::ByProposalMode(_) => ConfigUpdateErrorCode::ByProposalMode,
            UploadRefusal::SyncInProgress(_) => ConfigUpdateErrorCode::SyncInProgress,
            UploadRefusal::Other(_) => ConfigUpdateErrorCode::UploadRefused,
        };
        refusal(code, upload)
    }
}

impl State {
    /// Builds the uploads behind the `on_config_update` endpoint: the three
    /// well-known files, derived from `config` as seen by `canister_id`.
    ///
    /// `config` maps a name to each canister of a group. The names are labels
    /// for whoever reads the payload and are not interpreted. The same payload
    /// is sent unchanged to every canister it covers; each finds the entry
    /// carrying its own id.
    ///
    /// The group shares one Internet Identity derivation origin: the canister
    /// whose entry sets `derivation_origin`, served at
    /// `https://<canister-id>.<domain>` with the `domain` it names, `icp.net`
    /// if none. If no entry sets it, every canister is its own derivation
    /// origin, at `https://<canister-id>.icp.net`. The files are then:
    ///
    /// - [`IC_DOMAINS_KEY`]: this canister's own `domains`.
    /// - [`DERIVATION_ORIGIN_KEY`]: the derivation origin.
    /// - [`ALTERNATIVE_ORIGINS_KEY`]: who may derive against this canister.
    ///   - On the group's derivation origin: every other canister's
    ///     `https://<canister-id>.icp.net`, then every domain of every canister,
    ///     its own included.
    ///   - On a canister that is its own derivation origin for want of a
    ///     flagged one: its own domains.
    ///   - On any other canister: nobody, an empty list. Writing it replaces a
    ///     list left over from when the canister was the derivation origin.
    ///
    /// All three are always returned, so every call replaces whatever an
    /// earlier payload wrote.
    ///
    /// The payload is checked as a whole, not just the part this canister
    /// uses, so that every canister it is sent to reaches the same verdict.
    /// Refused: a payload that does not name this canister, a canister id or a
    /// domain listed twice, more than one derivation origin, a name that is
    /// not a bare hostname, and a derivation origin that would have to list
    /// more than [`MAX_ALTERNATIVE_ORIGINS`] origins. Names, the derivation
    /// origin's `domain` included, must be valid hostnames (see
    /// [`is_hostname`]), which is also what lets the JSON be written without
    /// an escaper. The `domain` is not one of the group's domains, so it is
    /// not counted against them for repeats.
    ///
    /// Hostnames are case-insensitive, so names differing only in case count
    /// as repeats, and every name is written in lowercase: a browser reports
    /// its origin in lowercase, and Internet Identity compares the origins in
    /// the list to it as strings.
    pub fn config_update_uploads(
        canister_id: Principal,
        config: &[(String, CanisterConfig)],
    ) -> Result<Vec<UploadAssetArguments>, ConfigUpdateError> {
        let mut ids = BTreeSet::new();
        let mut domains = BTreeSet::new();
        // The payload with its names lowercased, which is the only form in
        // which they are used from here on.
        let mut lowercased = Vec::with_capacity(config.len());
        for (name, entry) in config {
            if !ids.insert(entry.canister_id) {
                return Err(refusal(
                    ConfigUpdateErrorCode::DuplicateCanister,
                    format!("canister {} is listed more than once", entry.canister_id),
                ));
            }
            let invalid = |domain: &str| {
                refusal(
                    ConfigUpdateErrorCode::InvalidDomain,
                    format!(
                        "invalid domain name {domain:?} for {name:?}: expected a bare \
                         hostname such as \"example.com\" (dot-separated labels of \
                         letters, digits and '-')"
                    ),
                )
            };
            for domain in &entry.domains {
                if !is_hostname(domain) {
                    return Err(invalid(domain));
                }
                if !domains.insert(domain.to_ascii_lowercase()) {
                    return Err(refusal(
                        ConfigUpdateErrorCode::DuplicateDomain,
                        format!("domain name {domain:?} is listed more than once"),
                    ));
                }
            }
            if let Some(domain) = entry
                .derivation_origin
                .as_ref()
                .and_then(|o| o.domain.as_deref())
            {
                if !is_hostname(domain) {
                    return Err(invalid(domain));
                }
                // The origin's host is the domain with the canister id in
                // front, which has to be a hostname too: a `domain` near the
                // length limit is valid alone but not with the id.
                let host = format!("{}.{domain}", entry.canister_id);
                if !is_hostname(&host) {
                    return Err(refusal(
                        ConfigUpdateErrorCode::InvalidDomain,
                        format!(
                            "derivation origin domain {domain:?} for {name:?} is too \
                             long: with the canister id in front, {host:?} is not a \
                             valid hostname (at most 253 characters)"
                        ),
                    ));
                }
            }
            let mut entry = entry.clone();
            entry
                .domains
                .iter_mut()
                .chain(
                    entry
                        .derivation_origin
                        .iter_mut()
                        .flat_map(|o| o.domain.as_mut()),
                )
                .for_each(|d| d.make_ascii_lowercase());
            lowercased.push((name, entry));
        }
        let config = &lowercased;

        let Some((_, me)) = config.iter().find(|(_, e)| e.canister_id == canister_id) else {
            return Err(refusal(
                ConfigUpdateErrorCode::NoEntryForCanister,
                format!("no entry for this canister ({canister_id})"),
            ));
        };
        let mut flagged = config
            .iter()
            .filter_map(|(_, e)| Some((e.canister_id, e.derivation_origin.as_ref()?)));
        // The group's derivation origin canister, and the origin it is at.
        let group_origin = flagged.next().map(|(id, origin)| {
            let domain = origin.domain.as_deref().unwrap_or(DEFAULT_ORIGIN_DOMAIN);
            (id, canister_origin(id, domain))
        });
        if flagged.next().is_some() {
            return Err(refusal(
                ConfigUpdateErrorCode::MultipleDerivationOrigins,
                "more than one canister is marked as the derivation origin",
            ));
        }

        // What each derivation origin has to list, checked for all of them:
        // the whole group's on its one origin, or each canister's own domains
        // when each is its own origin.
        let origins_of_group = |origin: Principal| -> Vec<String> {
            let others = config
                .iter()
                .filter(|(_, e)| e.canister_id != origin)
                .map(|(_, e)| canister_origin(e.canister_id, DEFAULT_ORIGIN_DOMAIN));
            let domains = config
                .iter()
                .flat_map(|(_, e)| &e.domains)
                .map(|domain| format!("https://{domain}"));
            others.chain(domains).collect()
        };
        let own_origins = |entry: &CanisterConfig| -> Vec<String> {
            entry
                .domains
                .iter()
                .map(|domain| format!("https://{domain}"))
                .collect()
        };
        let too_many = |origin: &str, count: usize| {
            refusal(
                ConfigUpdateErrorCode::TooManyAlternativeOrigins,
                format!(
                    "{origin} would have to list {count} alternative origins, but \
                     Internet Identity accepts at most {MAX_ALTERNATIVE_ORIGINS}"
                ),
            )
        };
        let alternative_origins = match &group_origin {
            Some((origin_id, origin)) => {
                let origins = origins_of_group(*origin_id);
                if origins.len() > MAX_ALTERNATIVE_ORIGINS {
                    return Err(too_many(origin, origins.len()));
                }
                if *origin_id == canister_id {
                    origins
                } else {
                    Vec::new()
                }
            }
            None => {
                if let Some((_, e)) = config
                    .iter()
                    .find(|(_, e)| e.domains.len() > MAX_ALTERNATIVE_ORIGINS)
                {
                    return Err(too_many(
                        &canister_origin(e.canister_id, DEFAULT_ORIGIN_DOMAIN),
                        e.domains.len(),
                    ));
                }
                own_origins(me)
            }
        };

        let quoted: Vec<String> = alternative_origins
            .iter()
            .map(|origin| format!("\"{origin}\""))
            .collect();
        let alternative_origins = format!("{{\"alternativeOrigins\":[{}]}}", quoted.join(","));
        let ic_domains: String = me.domains.iter().map(|d| format!("{d}\n")).collect();
        let derivation_origin = match group_origin {
            Some((_, origin)) => origin,
            None => canister_origin(canister_id, DEFAULT_ORIGIN_DOMAIN),
        };

        Ok(vec![
            UploadAssetArguments {
                key: ALTERNATIVE_ORIGINS_KEY.to_string(),
                content_type: "application/json".to_string(),
                // Internet Identity fetches it from its own origin.
                headers: vec![("Access-Control-Allow-Origin".to_string(), "*".to_string())],
                content: ByteBuf::from(alternative_origins.into_bytes()),
            },
            UploadAssetArguments {
                key: DERIVATION_ORIGIN_KEY.to_string(),
                content_type: "text/plain".to_string(),
                headers: Vec::new(),
                content: ByteBuf::from(derivation_origin.into_bytes()),
            },
            UploadAssetArguments {
                key: IC_DOMAINS_KEY.to_string(),
                content_type: "text/plain".to_string(),
                headers: Vec::new(),
                content: ByteBuf::from(ic_domains.into_bytes()),
            },
        ])
    }
}
