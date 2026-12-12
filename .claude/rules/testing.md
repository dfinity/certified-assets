# Testing

Tests are organized around these components. Each runs independently.

## Asset preparation (`asset-prep`)

- **Location**: inline `#[cfg(test)]` modules in each [`crates/asset-prep/src/`](../../crates/asset-prep/src/)`*.rs` file
- **Run**: `cargo test -p asset-prep`

`asset-prep` is the native, local-only crate that turns a `dist/` directory into prepared assets + redirect rules + the canonical `state-hash::Manifest` (shared by `sync-core` and the `state-hash-cli` verifier). It owns directory scanning, MIME detection, encoding selection, `_headers`/`_redirects`/`_preserve` parsing, html-handling synthesis, the 404 convention, content chunking/hashing, the compression canary, and the `dist → Manifest` builder.

**Add tests here when** you change how files are discovered, how MIME/encodings are chosen, how `_headers`/`_redirects` parse, how html-handling/404 rules are synthesised, or how content is chunked/hashed into a manifest.

**Golden vectors live here** ([`compressors.rs`](../../crates/asset-prep/src/compressors.rs), [`canary.rs`](../../crates/asset-prep/src/canary.rs)): the canonical compressors' output bytes and the canonical canary fingerprint are pinned, because nothing in semver protects them and a drift silently costs every deployed canister a full re-upload. A failure there is a signal, not a nuisance — read the guidance above the vectors before updating them.

Compressors are **injected**, not fixed by the crate ([`compressors.rs`](../../crates/asset-prep/src/compressors.rs)), so tests that prepare anything need a registry to prepare with and are gated on the default `canonical-compressors` feature. `cargo build -p asset-prep --no-default-features` must still compile — that is the configuration a native embedder bringing its own compressors builds.

## State hash (`state-hash`)

- **Location**: inline `#[cfg(test)]` in [`crates/state-hash/src/lib.rs`](../../crates/state-hash/src/lib.rs)
- **Run**: `cargo test -p state-hash`

`state-hash` is the tiny no-WASI crate owning the `Manifest` type and the **frozen canonical byte format** + digest, used identically by the canister and the verifier. Includes golden-vector tests that pin the byte layout against silent drift.

**Add tests here when** you touch the manifest shape or the canonical serialization. A format change must bump `VERSION` and update the golden vectors.

## Canister (`canister-core`)

- **Location**: [`crates/canister-core/src/state/tests.rs`](../../crates/canister-core/src/state/tests.rs) (grouped into submodules by concern)
- **Run**: `cargo test -p canister-core`

`canister-core` is the library crate behind `canister`, layered into `store/` (durable stable-memory state), `cert/` (the certified-response tree), and `state/` (the `State` orchestrator). Its unit tests drive `State` through a mock system context — no live replica needed — and cover all canister behaviors: asset CRUD, encoding selection, HTTP semantics, certification, permissions, stable state, and streaming.

**Add tests here when** you change anything inside `canister-core`: new canister endpoints, modified serving logic, certification changes, permission rules, or upgrade/downgrade behavior.

## Plugin (`sync-core`)

- **Location**: inline `#[cfg(test)]` modules in each [`crates/sync-core/src/`](../../crates/sync-core/src/)`*.rs` file
- **Run**: `cargo test -p sync-core`

`sync-core` is the library crate behind `sync-plugin`. It has no WASI dependency and compiles natively, and depends on `asset-prep` for local `dist/` preparation. Its unit tests cover the **canister-call orchestration**: operation diffing against current canister state, chunk upload / batch sequencing, canister API calls and pagination, and authorization. (Local preparation — scanning, MIME/encoding, header/redirect parsing — is tested in `asset-prep`.)

**Add tests here when** you change any sync orchestration: how diffs against the canister are computed, how chunks are packed/uploaded, how batch operations are sequenced, or how permissions are managed. Prefer this over E2E for new logic — tests are fast and require no infrastructure.

## End-to-end (`e2e`)

- **Location**: [`crates/e2e/`](../../crates/e2e/) — split across focused test files (e.g. `sync.rs`, `redirects.rs`, `etag.rs`, `streaming.rs`, `protection.rs`, `preserve.rs`, `recipe.rs`, `state_hash.rs`)
- **Run**: `cargo test -p e2e`

E2E tests verify that the canister and plugin work correctly together through the `icp` CLI against a live local replica — deploy, re-sync, content update/deletion, serving, certification, redirects, headers, streaming/range, ETag, env cookie, upgrade persistence, access protection, and recipe resolution. One test also runs the `icp canister call` snippets **extracted from the committed docs** ([`protection.rs`](../../crates/e2e/tests/protection.rs)'s `documented_calls_are_accepted_by_the_canister`), so a documented call form can't drift from the canister's interface unnoticed — extend it rather than hand-copying a snippet into a new test. [`preserve.rs`](../../crates/e2e/tests/preserve.rs) does the same for the `upload_asset`, `upload_assets` and `on_config_update` calls in `docs/site-files.md`.

One test ([`sns.rs`](../../crates/e2e/tests/sns.rs)) goes further and drives a **real
SNS**. Its fixture sets `nns: true`, which makes the local network's PocketIC boot
with NNS governance, an SNS subnet, and SNS-W preloaded with the SNS wasms; the test
then reaches PocketIC directly (via `pocketic_instance`, read out of the network
descriptor) to send `deploy_new_sns` *as* the NNS governance canister, which is the
only principal SNS-W accepts it from. Everything after that is real
`ic-sns-governance`: registering a generic nervous system function and adopting a
proposal that commits a prepared asset state. It needs no bazel, no ic monorepo and
no dfx, and costs ~30s.

Each test deploys a **project**, of which there are two kinds:

- **Examples** — runnable, documented showcases under [`examples/`](../../examples/), loaded with `setup_example("<name>")`. Each is both what a human runs (`cd examples/<name> && icp deploy`) *and* a regression test, so it must stay clean and its README accurate.
- **Fixtures** — throwaway, test-only inputs under [`crates/e2e/tests/fixture/`](../../crates/e2e/tests/fixture/), loaded with `setup_project("<name>")`. Use these for scenarios that aren't showcase-worthy (a rejection case, a WASI-path edge, offline-only recipe wiring).

Both are deployed from a **throwaway copy** created two directory levels below the repo root (so the committed `../../dist/*.wasm` pins resolve), never in place — a test may freely mutate its copy, tests run in parallel, and a developer's own `.icp/` is never disturbed. The harness (`copy_project`, `setup_example`, `setup_project`) lives in [`crates/e2e/src/lib.rs`](../../crates/e2e/src/lib.rs).

**Add tests here when** you introduce a new top-level workflow or change how the plugin integrates with the CLI or canister in a way unit tests cannot exercise — a new deploy mode, a wire-protocol change, or a user-facing feature worth showcasing. Prefer promoting a showcase-worthy scenario to an `examples/` project (with a README, via `setup_example`) over a bare fixture. Keep this suite small; unit tests are preferred for logic coverage.
