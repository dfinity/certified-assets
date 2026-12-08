# Certified Assets

An ICP assets canister and `icp-cli` sync plugin for serving certified static assets.

## Documentation

- **Using it** — to deploy a site, see the [user documentation](docs/overview.md):
  [getting started](docs/overview.md), [routing & clean URLs](docs/routing.md),
  [single-page apps](docs/routing.md#single-page-apps-spa),
  [redirects](docs/redirects.md), [custom headers](docs/headers.md),
  [site files](docs/site-files.md), [access protection](docs/access-protection.md),
  [verifying contents](docs/verifying-contents.md),
  [deploys by proposal](docs/governance.md), and
  [how it works](docs/how-it-works.md).
- **Examples** — runnable projects in [`examples/`](examples/): a minimal static
  site, custom headers, redirects, clean URLs, a catch-all 404, a single-page app,
  and access protection. Each deploys with `icp deploy` and doubles as an e2e test.
- **Hacking on it** — see [`ARCHITECTURE.md`](ARCHITECTURE.md) for the crate layout
  and how the canister and plugin fit together.

The rest of this README covers building, releasing, and the recipe — the mechanics a
contributor or releaser needs.

## Building the wasm

```sh
make wasm        # build both modules into dist/
make canister    # canister wasm only
make plugin      # sync-plugin wasm only
make release     # publishable build (canister + plugin + candid + checksums)
```

Artifacts land in `dist/` under stable names (`dist/canister.wasm`,
`dist/plugin.wasm`). The [`Makefile`](Makefile) is the single source of truth
for the build recipe — which target triple and profile each module uses — and
is reused by the e2e tests and the release workflow so they all ship the same
artifacts. The canister is built with the size-optimized `canister-release`
profile (see [`Cargo.toml`](Cargo.toml)).

`make wasm` is what the tests and manual builds use; it needs no extra tooling.
`make release` produces the publishable artifacts under separate `*-release`
names (so it never clobbers the plain `dist/canister.wasm`/`dist/plugin.wasm`):

- `dist/canister-release.wasm` — [`certified-assets.did`](certified-assets.did)
  attached as `candid:service` metadata via [`ic-wasm`](https://crates.io/crates/ic-wasm)
  (`cargo install ic-wasm`), and `dist/canister-release.wasm.gz`, its gzipped form.
- `dist/plugin-release.wasm` — copied as-is for now; it'll be gzipped once the
  icp-cli sync plugin can load a gzipped wasi module.
- `dist/certified-assets.did` — the candid interface, for integrators.
- `dist/<file>.sha256` — a SHA-256 checksum beside each published file, so a
  downloaded artifact can be verified on its own (`shasum -a 256 -c <file>.sha256`).

The release identity stamped into **both** modules is the single workspace
semver from [`Cargo.toml`](Cargo.toml), read at build time from
`CARGO_PKG_VERSION` — so every build (dev or release) knows its own version and
a deployed canister only pairs with the sync plugin that reports the identical
version. See Releasing for what the number means and how to bump it.

## Releasing

Every crate shares one semver, and that version doubles as the canister↔plugin
release identity: the canister returns it from the `version` query and the
plugin refuses to sync unless it matches its own exactly (they're a locked
pair). The version *value* also says whether moving the canister between two
releases keeps its state:

| Change | Bump | Canister switch |
| --- | --- | --- |
| **Non-breaking** | minor or patch (`1.0.0 → 1.1.0`, `1.0.0 → 1.0.1`) | in-place `upgrade`; `post_upgrade` recovers all state |
| **Breaking** | major (`1.x.y → 2.0.0`) | `reinstall`; state is wiped, a fresh sync re-uploads everything |

(Before `1.0.0` it followed Cargo's 0.x rule: a minor bump was the breaking one.
The last pre-1.0 series, `0.4.x`, is the exception: `1.0.0` keeps its stable-state
layout, so `0.4.x` counts as part of the `1.x` series and `0.4.x → 1.x` is an
in-place upgrade.) Choosing breaking vs
non-breaking is a deliberate call — the axis is canister *state* upgradability —
so bump it by hand:

```sh
# 1. edit version in [workspace.package] in Cargo.toml, commit
make tag                 # tags HEAD `v<version>` from Cargo.toml (prints the push command)
git push origin v<version>   # triggers .github/workflows/release.yml
```

The workflow re-reads the version from `Cargo.toml`, rejects a tag that doesn't
match, then runs `make release` and publishes `dist/canister-release.wasm.gz`
and `dist/plugin-release.wasm` to a GitHub release named for the version.

### Betas

To let people try a release before it is final, set the version to
`<major>.<minor>.<patch>-beta.<n>` (e.g. `1.1.0-beta.1`) and tag it the same way.
`-beta.<n>` is the only suffix the build accepts.

- **It is its own version.** The canister reports `1.1.0-beta.1` and only the
  `1.1.0-beta.1` plugin syncs to it. It sorts before `1.1.0` and after `1.0.x`.
- **It is published as a GitHub pre-release**, never as "Latest", with the same
  artifacts as a release, `recipe.hbs` included. It is not published to the recipe
  registry: `scripts/publish-recipe.sh` refuses a beta. To try one, point a project
  at the pre-release's `recipe.hbs`.
- **It is in the series of the release it leads up to.** Moving from a beta to the
  next beta or to the final release is an in-place upgrade, so stable state written
  by a beta has to stay readable. A stable-state shape that shipped in a beta can't
  be changed before the final release without breaking the canisters that tried it.

## Recipe

Most users don't reference the canister/plugin wasm directly — they use the
**recipe** published to [`dfinity/icp-cli-recipes`](https://github.com/dfinity/icp-cli-recipes),
which `icp-cli` expands into a canister build + sync config:

```yaml
canisters:
  - name: frontend
    recipe:
      type: "@dfinity/static-site@v1.0.0"
      configuration:
        dir: dist           # required: the single asset directory
        build: [npm run build]   # optional: commands run before sync
        # presync: [npm run build]  # optional: like build, but at sync time with canister IDs in env
        # metadata: [...]    # optional: name/value pairs injected via ic-wasm
```

The recipe (`recipe.hbs`) is generated from one source —
[`crates/recipe-gen/src/recipe.hbs.in`](crates/recipe-gen/src/recipe.hbs.in) —
in two variants that differ only in how the wasm is pinned:

```sh
make recipe-local        # pins wasm by local path -> dist/recipe.local.hbs (for manual testing)
make recipe-release      # pins wasm by release URL + sha256 -> dist/recipe.hbs (what CI attaches to the release)
```

The release CI runs `make recipe-release` and attaches the resulting `recipe.hbs`
to the GitHub release, so the published recipe has a canonical, verifiable origin.

The e2e tests exercise the local variant through the real `icp` CLI
([`crates/e2e/tests/recipe.rs`](crates/e2e/tests/recipe.rs)), and `recipe-gen`'s
unit tests assert every config field renders to valid icp-cli YAML.

To publish a new recipe version after a `v<version>` release exists:

```sh
scripts/publish-recipe.sh v<version>          # downloads the release recipe + commits on a branch in ../icp-cli-recipes; prints the PR command
scripts/publish-recipe.sh v<version> --push   # also pushes and opens the PR
```

The script downloads the release's `recipe.hbs` asset (the exact file the release
CI generated), branches off a fresh `origin/main` in your icp-cli-recipes clone,
and writes `recipes/static-site/{recipe.hbs,README.md}` — committing the release
asset verbatim rather than regenerating it. The PR links back to that asset so
reviewers can verify the two are identical. After the PR merges, tag
`static-site-v<version>` in icp-cli-recipes to cut the recipe release.

## Candid interface

[`certified-assets.did`](certified-assets.did) is the canister's public interface
and the single source of truth for its Candid types. The `candid_interface_compatibility` test
in [`crates/canister/src/lib.rs`](crates/canister/src/lib.rs) checks the
Rust-exported service against this file (via `service_equal`), so the two stay in
lockstep.

The HTTP types (`HeaderField`, `HttpRequest`, `HttpResponse`) come from the official
[IC HTTP Gateway specification](https://docs.internetcomputer.org/references/http-gateway-protocol-spec/).
This canister doesn't use the streaming-callback strategy — large assets are served as
certified `206` range responses the gateway reassembles into a full `200` — so
`HttpResponse` carries no `streaming_strategy` field and there is no streaming-callback
token, strategy, or method. The file is self-contained (no `import`) so it can be
attached to the canister wasm as Candid metadata.
