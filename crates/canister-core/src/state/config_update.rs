//! The pure half of the `on_config_update` endpoint: turning the config of a
//! group of canisters into the three well-known files this canister serves
//! about itself. Writing them is an ordinary [`State::begin_upload_assets`].

use super::State;
use candid::Principal;
use serde_bytes::ByteBuf;
use std::collections::BTreeSet;
use wire_types::{CanisterConfig, UploadAssetArguments};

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

/// The origin a canister is served from when it has no custom domain, and the
/// form every derivation origin written here takes.
fn canister_origin(canister_id: Principal) -> String {
    format!("https://{canister_id}.icp0.io")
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
    /// whose entry sets `derivation_origin_canister`. If no entry does, every
    /// canister is its own derivation origin. The files are then:
    ///
    /// - [`IC_DOMAINS_KEY`]: this canister's own `domains`.
    /// - [`DERIVATION_ORIGIN_KEY`]: the derivation origin canister's
    ///   `https://<canister-id>.icp0.io`.
    /// - [`ALTERNATIVE_ORIGINS_KEY`]: who may derive against this canister.
    ///   - On the group's derivation origin: every other canister's
    ///     `https://<canister-id>.icp0.io`, then every domain of every canister,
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
    /// more than [`MAX_ALTERNATIVE_ORIGINS`] origins. Names are held to the
    /// hostname alphabet, which is also what lets the JSON be written without
    /// an escaper; hostnames are case-insensitive, so names differing only in
    /// case count as repeats.
    pub fn config_update_uploads(
        canister_id: Principal,
        config: &[(String, CanisterConfig)],
    ) -> Result<Vec<UploadAssetArguments>, String> {
        let mut ids = BTreeSet::new();
        let mut domains = BTreeSet::new();
        for (name, entry) in config {
            if !ids.insert(entry.canister_id) {
                return Err(format!(
                    "canister {} is listed more than once",
                    entry.canister_id
                ));
            }
            for domain in &entry.domains {
                let valid = !domain.is_empty()
                    && domain
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                if !valid {
                    return Err(format!(
                        "invalid domain name {domain:?} for {name:?}: expected a bare \
                         hostname such as \"example.com\" (letters, digits, '-' and '.')"
                    ));
                }
                if !domains.insert(domain.to_ascii_lowercase()) {
                    return Err(format!("domain name {domain:?} is listed more than once"));
                }
            }
        }

        let Some((_, me)) = config.iter().find(|(_, e)| e.canister_id == canister_id) else {
            return Err(format!("no entry for this canister ({canister_id})"));
        };
        let mut flagged = config
            .iter()
            .filter(|(_, e)| e.derivation_origin_canister == Some(true));
        let group_origin = flagged.next().map(|(_, e)| e.canister_id);
        if flagged.next().is_some() {
            return Err("more than one canister is marked as the derivation origin".to_string());
        }

        // What each derivation origin has to list, checked for all of them:
        // the whole group's on its one origin, or each canister's own domains
        // when each is its own origin.
        let origins_of_group = |origin: Principal| -> Vec<String> {
            let others = config
                .iter()
                .filter(|(_, e)| e.canister_id != origin)
                .map(|(_, e)| canister_origin(e.canister_id));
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
        let too_many = |origin: Principal, count: usize| {
            format!(
                "{} would have to list {count} alternative origins, but Internet \
                 Identity accepts at most {MAX_ALTERNATIVE_ORIGINS}",
                canister_origin(origin)
            )
        };
        let alternative_origins = match group_origin {
            Some(origin) => {
                let origins = origins_of_group(origin);
                if origins.len() > MAX_ALTERNATIVE_ORIGINS {
                    return Err(too_many(origin, origins.len()));
                }
                if origin == canister_id {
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
                    return Err(too_many(e.canister_id, e.domains.len()));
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
        let derivation_origin = canister_origin(group_origin.unwrap_or(canister_id));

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
