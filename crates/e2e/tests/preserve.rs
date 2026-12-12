//! `upload_asset` / `upload_assets` + `_preserve`: the discouraged escape hatch for a file that is
//! written outside a deploy and kept across later ones. Also `on_config_update`, which writes
//! its files the same way.

use e2e::{
    LocalNetwork, canister_id, committed_doc, documented_calls, http_fetch, icp_cmd, setup_example,
};
use reqwest::StatusCode;
use std::fs;
use std::path::Path;
use wire_types::{ConfigUpdateResult, ErrorCode};

const ORIGINS: &str = "/.well-known/ii-alternative-origins";
const BANNER: &str = "/uploads/banner.txt";

/// Deploys and returns the combined output. `--debug` surfaces the sync plugin's
/// own log lines, which is where it reports what it kept.
fn deploy(project: &std::path::Path) -> String {
    let output = icp_cmd(project)
        .args(["--debug", "deploy"])
        .assert()
        .success()
        .get_output()
        .clone();
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

/// Upload files with the calls `docs/site-files.md` documents, one with
/// `upload_asset` and then a batch with `upload_assets`, then check that a deploy
/// keeps a file while `_preserve` names it and deletes it once it doesn't.
///
/// Running the committed snippet, rather than a hand-written copy, is what keeps
/// the documented call form from drifting from the canister's interface.
#[test]
fn uploaded_file_survives_deploys_only_while_preserved() {
    let tmp = setup_example("static-site");
    let project = tmp.path();
    let _network = LocalNetwork::start(project);
    deploy(project);

    // The single upload first, then the batch, which replaces the same file
    // and adds a second one.
    let doc = committed_doc("docs/site-files.md");
    for method in ["upload_asset", "upload_assets"] {
        let calls = documented_calls(&doc, &[method]);
        assert_eq!(calls.len(), 1, "expected one documented {method} call");
        let (method, args) = &calls[0];
        icp_cmd(project)
            .args(["canister", "call", "frontend", method, args])
            .assert()
            .success();
    }

    let response = http_fetch(project, ORIGINS);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.text().unwrap(),
        r#"{"alternativeOrigins":["https://example.com"]}"#
    );

    let response = http_fetch(project, BANNER);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().unwrap(), "Back soon");

    // Kept: the project doesn't ship the file, but `_preserve` names it. The
    // banner isn't named, so the same deploy deletes it.
    fs::write(project.join("dist/_preserve"), format!("{ORIGINS}\n")).unwrap();
    let output = deploy(project);
    assert!(
        output.contains("keeping 1 preserved asset(s)"),
        "expected the deploy to report the kept file; got:\n{output}"
    );
    assert_eq!(http_fetch(project, ORIGINS).status(), StatusCode::OK);
    assert_eq!(http_fetch(project, BANNER).status(), StatusCode::NOT_FOUND);

    // Not named any more: an ordinary deploy deletes it.
    fs::remove_file(project.join("dist/_preserve")).unwrap();
    deploy(project);
    assert_eq!(http_fetch(project, ORIGINS).status(), StatusCode::NOT_FOUND);
}

/// Send the `on_config_update` call `docs/site-files.md` documents, with the
/// documented derivation origin canister's id swapped for the deployed one,
/// and check the three files it writes.
#[test]
fn documented_config_update_writes_the_three_well_known_files() {
    /// The id the documented call gives the canister serving the group's
    /// derivation origin.
    const DOCUMENTED_ID: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";

    let tmp = setup_example("static-site");
    let project = tmp.path();
    let _network = LocalNetwork::start(project);
    deploy(project);
    let id = canister_id(project, "frontend");

    let calls = documented_calls(&committed_doc("docs/site-files.md"), &["on_config_update"]);
    assert_eq!(
        calls.len(),
        1,
        "expected one documented on_config_update call"
    );
    let (method, args) = &calls[0];
    assert!(args.contains(DOCUMENTED_ID), "{args}");
    // The wasm the tests deploy carries no interface, unlike a release build,
    // so the CLI is handed the committed one: it types the documented
    // arguments the way it does for a reader, where an omitted `opt` field
    // reads as `null`. The reply is decoded here all the same, as raw bytes.
    let did = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../certified-assets.did");
    let send = |args: &str| -> ConfigUpdateResult {
        let output = icp_cmd(project)
            .args(["canister", "call", "frontend", method, args, "-o", "hex"])
            .arg("--candid")
            .arg(&did)
            .assert()
            .success()
            .get_output()
            .clone();
        let bytes = hex::decode(String::from_utf8_lossy(&output.stdout).trim()).expect("hex reply");
        candid::decode_one(&bytes).expect("failed to decode the on_config_update reply")
    };
    assert_eq!(
        send(&args.replace(DOCUMENTED_ID, &id)),
        ConfigUpdateResult::Ok
    );

    let text = |path: &str| {
        let response = http_fetch(project, path);
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        response.text().unwrap()
    };
    // It serves `example.com`, the other canister's derivation origin too, so
    // it lists that canister's domains after its own.
    assert_eq!(
        text(ORIGINS),
        "{\"alternativeOrigins\":[\"https://example.com\",\"https://www.example.com\",\
         \"https://hr.example.com\"]}"
    );
    assert_eq!(
        text("/.well-known/ii-derivation-origin"),
        "https://example.com"
    );
    assert_eq!(
        text("/.well-known/ic-domains"),
        "example.com\nwww.example.com\n"
    );

    // The unchanged documented call names two other canisters: refused, with
    // the reason in the reply and the files as they were.
    match send(args) {
        ConfigUpdateResult::Err(error) => {
            assert_eq!(
                error.code,
                ErrorCode::NoEntryForCanister.as_str(),
                "{}",
                error.message
            )
        }
        ConfigUpdateResult::Ok => panic!("a payload not naming the canister was accepted"),
    }
    assert_eq!(
        text("/.well-known/ii-derivation-origin"),
        "https://example.com"
    );

    // Without a derivation origin of its own, the file is deleted.
    let without_origin = args.replace(DOCUMENTED_ID, &id).replacen(
        "; derivation_origin = opt \"example.com\"",
        "",
        1,
    );
    assert_ne!(without_origin, args.replace(DOCUMENTED_ID, &id));
    assert_eq!(send(&without_origin), ConfigUpdateResult::Ok);
    assert_eq!(
        http_fetch(project, "/.well-known/ii-derivation-origin").status(),
        StatusCode::NOT_FOUND
    );
}
