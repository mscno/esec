# v0.28.0

- Add `--recovery` and `--recovery-format` to `esec run` to decrypt with an offline 24-word recovery phrase in memory via the hidden controlling terminal prompt and inject environment variables directly into the child process without writing plaintext to stdout or disk, saving an identity, or falling back to local credentials.

# v0.27.0

- Upgrade `filippo.io/age` to `v1.4.0` (plus `kong`, `golang.org/x/crypto`, `sys`, `term`, `text`) with native `filippo.io/age/tag` support for `age1tag1…` and post-quantum `age1tagpq1…` hardware recipients alongside legacy `age1yubikey1…`.
- Support `age-plugin-yubikey` `v0.6.0` slot discovery: match both `# Recipient:` and `# Legacy recipient:` lines in `age-plugin-yubikey --identity`, and probe `--list-all` (with `--list` fallback) during `esec setup` so `0.5.x` and `0.6.x` always-touch YubiKey slots both decrypt and verify cleanly.

# v0.26.0

- Write `recipients` and `recovery_recipients` lists one entry per line, even for a single key, so they are easy to read and swap.
- Allow naming your own recipients in `~/.config/esec/age.toml` with the same `{ key = "age1…", name = "…" }` entries, including `developer_recipient`. `init`, `adopt`, `apply` and `recipients` name unnamed keys in `esec.toml` from it; this machine's developer key defaults to `user@host`. Names in `esec.toml` win. `esec identity list` shows the names.

# v0.25.0

- Allow naming recipients in `esec.toml`: entries of `recipients` and `recovery_recipients` may be `{ key = "age1…", name = "…" }` beside bare keys. Names are labels only and grant no access; `recipients` and `plan` show them, and rewrites keep them. Multi-line recipient lists are now edited in place instead of rewriting the whole file.

# v0.24.0

- Add root `[workspace.members]` indexes over independent stores, with no inherited keys, recipients or policy.
- Add global `--member NAME` selection for store operations while preserving caller-relative import/export paths and child working directories. Existing commands inside stores keep working unchanged.
- Add read-only `check/status/plan/files --workspace` with sorted per-member JSON/text reports, independent plan hashes, CI drift checks and continued reporting when a member is invalid. Apply remains scoped to one store.
- Reject mixed workspace/store manifests, ambiguous root environment selection, unsafe member paths, symlinked members, overlapping stores and nested repository/workspace boundaries.

# v0.23.0

- Add `blob set/get/run` for exact text or binary credential files up to 1 MiB, stored as versioned base64 inside existing encrypted values and protected by the environment's recipients and rotation.
- Import from a file or stdin with revision-checked ciphertext writes; export exact bytes to stdout or a new 0600 file without overwriting existing paths.
- Run tools with selected blobs in private 0700 temporary directories and 0600 files, passing only their paths through explicit environment variables. Clean up after success, failure, start errors, SIGINT and SIGTERM. Disk materialization requires Unix permissions; Windows supports imports and stdout exports.
- Allow `set --create` and `blob set --create` to add simple top-level JSON and TOML keys while preserving existing ciphertext and numeric values.

# v0.22.1

- Add `init --format env|etoml|ejson|eyaml|eyml`, persisted in esec.toml and checked against existing project configuration.
- Support consented initialization of existing TOML/JSON/YAML plaintext while preserving native arrays, tables and large integer values.
- Fix empty EJSON initialization failing its round-trip check; new files still contain only a public key.
- Add creation, decryption, consent, custom filename and format-conflict regression tests.

# v0.22.0

- Add non-decrypting `check --ci` for managed ciphertext and public access drift.
- Add `set ENV KEY` with private prompts or exact stdin, encrypted revision-checked writes.
- Add optional APP_ENV-style binding and dev/test inherited override policy in esec.toml.
- Add `run --explain [--json]` and `diff --keys-only [--json]` without revealing values.
- Document public nested configuration, local overrides and encrypted environment separation.
- Bind embedded standalone keys to their matching applied access records and authenticated recipient policy.
- Bundle the updated CLI in both macOS app architectures.

# v0.21.1

- Fix initialization of plaintext dotenv files that retain an old public-key
  header. `init --encrypt-existing` replaces the header and preserves values;
  encrypted and mixed files still require adoption. Missing files contain only
  a public key, and example files are never copied.
- Add `adopt --project org/repo` to bootstrap missing project metadata only after
  successful decryption and verification. Support legacy project keyrings during
  bootstrap and reject orphaned access data rather than guessing its policy.
- Fix adoption with a project-only `esec.toml` and improve migration errors.

# v0.21.0

- Add offline 24-word recovery identity creation/import, optional passphrases,
  public recipient inspection, verification, and explicit private identity export.
  Phrase/passphrase input uses a hidden controlling terminal; only public defaults
  are stored. Support the historical Vault v2 root derivation explicitly.
- Add `decrypt --recovery`, `apply --recovery`, and `adopt --recovery` with exclusive in-memory identity
  use. Wrong phrases/passphrases never fall back to other local credentials.
- Include configured recovery recipients in new dev and production environments.
  Existing per-environment TOML lists remain authoritative; removals are applied
  with rotation and are never silently undone by local defaults. Public recovery
  role labels distinguish offline recovery from everyday developer identities.

# v0.20.0

- Remove broker RPC, remote forwarding, daemon notifications, the legacy setup
  wizard, and retired service command dispatch. Reads and inspection stay local.
  Preserve offline raw-key, sealed-keyring, and historical age-envelope readers.
- Add `plan`, `apply`, and `status --check` for desired access in `esec.toml`.
  Plans disclose recipient additions/removals, software production access, and
  missing migration metadata. Interactive changes require confirmation; scripts
  must bind approval to an exact plan hash, with extra sensitive-change approval.
- Record applied policy alongside immutable sealed keys and authenticate it in
  the encrypted payload. Warn on drift; never treat editing TOML as completed
  revocation. Prepare all selected environments before publishing ciphertext.
- Keep production defaults limited to YubiKeys and explicit deployment
  identities. Development software identities cannot be reused for production.
  Document Linux developer onboarding and independent deployment identities.
- Confirm recipient CLI edits and retain historical generations. Keep support
  for explicit plaintext-adoption consent, revision checks, and write repair.

# v0.19.0

- Add standalone `setup`, `init`, `adopt`, `recipients`, `rotate`, `repair`, and
  `identity create`. Machine defaults use a local age identity for development,
  pasted YubiKey recipients for production and recovery, and explicit deployment
  recipients. No Esec server, account, or daemon is required.
- Seal environment keys to age recipients in versioned `.esec/keys/` files.
  Recipient changes rotate keys and ciphertext together, retain historical
  generations, detect concurrent edits, and support interrupted-write repair.
  Standalone metadata fails closed instead of falling back to raw keys.
- Require always-touch metadata for YubiKey decryption. Hardware recipients can
  be pasted during setup without connecting a key. Each recipient is an
  independent way to decrypt; software deployment/recovery identities do not
  require hardware touch.
- Initialize missing files with only a public key. Ask explicitly before
  encrypting existing plaintext, including multiline values. Keep raw-key and
  keyring compatibility for legacy files; rename the old wizard `legacy-setup`.
- Add `run --preserve-env NAME` for explicit local process overrides, including
  empty values, while file values remain the default.
- Move the optional macOS credential browser into Esec. Browse local projects,
  show values on single-line rows, compare environments, and save edits encrypted.
  The app bundles its matching CLI and has no Vault UI, helper, daemon, or server
  connection. Show/Hide, Lock, read-route badges, masked hardware prompts, and
  revision-checked encrypted saves remain available.
- Add local `files` and `secrets show/update` document commands. GUI values and
  PINs travel through pipes; reads leave disk untouched and edits write only
  ciphertext. Cancelling or locking cancels pending reads and hardware prompts.
- Publish ad-hoc signed macOS app archives for Apple Silicon and Intel with
  checksums and build provenance. Developer ID signing/notarization is deferred.

Existing projects are not automatically migrated. Start with `esec setup` and
`esec adopt dev`, verify access and independent recovery, and then migrate other
environments deliberately. Keep old keys, seals, and backups for historical
recovery. Older Esec versions and other implementations cannot read the new
standalone seal layout. Revocation cannot erase previously copied secrets or
revoke old ciphertext; rotate upstream credentials after exposure.

# v0.18.3

- Local setup now creates new secrets files with only their public key. Never
  copy values from `.env.example` or other configured example templates.
- Pairs with esec-vault v0.29.5, which asks before encrypting existing plaintext
  during project initialization and preserves already-encrypted files.

# v0.18.2

- Add successful-read route metadata for GUI integrations, including local keys,
  sealed identities, workload credentials, and local or forwarded brokers.
  Failed reads return no route metadata; existing decryption APIs remain compatible.

# v0.18.1

- Update setup and backup guidance for server-first esec-vault v0.29.0.
  Local keyrings and existing encrypt/decrypt commands remain compatible.
- Keep the unified read and inspection API from v0.18.0; GUI and editor
  integrations now use that published interface.

# v0.18.0

Pairs with esec-vault v0.28.0 for daemon reads. Upgrade the managed daemon
with `esec vault daemon upgrade` after installing it.

- **One read interface.** `decrypt`, `get`, `export` and `run` use one exact
  resolver and access planner. Explicit filenames resolve in their own
  project; custom patterns and shared-key protection are respected.
  Guarded reads select the daemon before ordinary cached keys. Explicit
  age workload identities and explicit public-key-addressed process keys remain unattended authorized recipients.
- **Consistent output.** The daemon returns a document rather than a
  transformed environment map. `decrypt` preserves its original format;
  `get`, `export` and `run` parse the same document on either route.
- **`esec inspect ENV [--json]`** reports public identity metadata, file,
  key availability, seal integrity, guard, route and stable blocker codes.
  It opens no secret-store entries or seals and requests no approval.
  Presence is distinguished from verified usability.
- **Personal reader seals** can open directly with the identity in this
  machine's configured secret store; no cloud request or sync is needed.
- Shared seal record types and signature checks are now in `pkg/seal`, so
  core and vault use the same metadata when planning reads. Old daemons
  fail with an upgrade instruction rather than changing output formats.

# v0.17.0

- **Environment names match exactly.** Removed built-in and configured
  environment aliases from file discovery and private-key lookup. `prod`
  no longer discovers `production` or reads `ESEC_PRIVATE_KEY_PRODUCTION`,
  and the reverse is also true. The same applies to `dev`/`development`
  and `stage`/`staging`. Use the environment's exact name or an explicit
  filename; existing encrypted files and keys do not need rotation.
- Removed `[aliases]` from the shared preferences. Delete that section from
  `~/.config/esec/config.toml` (or `ESEC_CONFIG`); it is now rejected as an
  unknown field rather than silently selecting another environment.

# v0.16.0

- **`esec setup`** creates a project, or adds environments, from a wizard or
  from flags. With esec-vault v0.26.0 or later signed in, it checks that the
  name is free (`esec vault project check`) and runs `project init`. Otherwise
  `--local` writes `esec.toml`, secrets files and keys on this machine only.
  This is not `esec vault setup`, which creates a personal identity.

# v0.15.0

- Removed `requires` in `esec.toml` and `projectfile.File.CheckRequires`
  (added in v0.14.0): a too-old esec reports its own error. A file that
  still has `requires` works; esec lists the key as unknown.

# v0.14.1

- Fix: `projectfile.File.CheckRequires` panicked when given an empty
  version, as a program built without version information can pass. It now
  skips the check, as for a development build. The esec CLI was not
  affected: it always passes a version.

# v0.14.0

- **`requires` in `esec.toml`:** the oldest esec that may work with the
  project, such as `requires = ">= 0.14"`. esec refuses to run in the
  project when it is older, and says how to update; a development build
  (`dev`) is not checked. `projectfile.File.CheckRequires` lets other tools
  apply the same rule. Versions before v0.14.0 list the key as unknown and
  carry on.
- README: install esec once per machine rather than pinning it per project.

# v0.13.0

- **`esec run`, `esec decrypt` and `esec get` read guarded environments.**
  A guarded key is sealed to its readers' security keys only, so esec cannot
  be given it. With an environment name (not a path), these commands now hand
  the read to `esec vault run` or `esec vault decrypt` when esec-vault
  (v0.24.1 or later) is on `PATH`: its background service shows a dialog and
  waits for a touch, and esec never holds the key. `esec decrypt` then prints
  `KEY=value` lines rather than the file. `esec export` does not hand over,
  since tools read its output. Without esec-vault, the error is unchanged.
- The key-not-found hint names `esec vault sync` (`team sync` is gone in
  esec-vault v0.25.0).
- README: environment names resolve across every format (two matching files
  are an error), not to `.ejson` by default; the key lookup order includes the
  sealed key in `.esec/<env>.age`; first setup is `esec vault setup`; sharing
  a component's key is `esec vault share ENV --with LOGIN`; encrypted keyring
  files are made with `esec vault keyring protect`.

# v0.12.2

- `esec decrypt` on a guarded environment names the commands that read it,
  for that environment: `esec vault decrypt ENV [KEY]` (esec-vault v0.24.1)
  or `esec vault run ENV -- COMMAND`. It no longer suggests exporting or
  saving the private key, which no guarded key can be given as.

# v0.12.1

- Document the companion esec-vault v0.23.0 self-service personal/work tenant
  flow, collision recovery and receiving-owner project transfers through
  `esec vault`. The companion CLI and upgraded vault server implement these
  features; this release does not change the esec library or file formats.

# v0.12.0

- **`esec.toml` replaces `.esec-project`** (no compatibility): the project
  id, how its secrets files are named (applied over `config.toml`, so every
  machine finds them alike), and each environment's public key, guard and
  readers. Edits keep comments and layout; unknown keys are listed, not
  fatal, so an older esec reads a file a newer one wrote.
- **Sealed keys**: an environment's private key can live in the repository
  as `.esec/<env>.age`, a standard age file to its readers (`pkg/seal`).
  When no keyring holds the key, esec opens it with the identity in
  `ESEC_AGE_IDENTITY` or `ESEC_AGE_IDENTITY_FILE`, checking the project,
  environment and the public key the files use: CI and deploys need only
  esec.
- **Embedded seals**: a binary that embeds `esec.toml`, its file and
  `.esec/<env>.age` decrypts with `ESEC_AGE_IDENTITY` alone, a secret that
  survives rotation; with no `ESEC_PRIVATE_KEY*` set, the environment is
  the one whose seal the identity opens. `ESEC_PRIVATE_KEY_<ENV>` still
  comes first. `esec.DecryptFromFS` decrypts from any `fs.FS`.

# v0.11.0

- Help that agents and people can find their way with. `esec` alone and
  `esec help <command>` show help; the overview explains files, keys and
  environment names with examples, and each command's help has examples.
- `esec --help` lists commands that `esec-<name>` programs on `PATH` add,
  such as `esec vault`, and says how to install esec-vault when it is
  missing. `esec vault` without esec-vault now says that, instead of
  "unexpected argument vault".
- A missing secrets file names the secrets files that do exist, and points
  to `--format env` when the environment has a `.env` file rather than
  `.ejson`.
- A missing private key lists the ways to provide it. The library returns it
  as `*esec.KeyNotFoundError`, which matches `esec.ErrKeyNotFound`; the
  message is unchanged.
- `esec run` without a command shows how to call it.
- Usage errors print the usage on stderr, keeping stdout clean.
- Fix: `esec export` and `esec capabilities` could be taken over by an
  `esec-export` or `esec-capabilities` program on `PATH`.

# v0.10.1

- Fix the release workflow: `sigstore/cosign-installer` has no `v4` tag, so
  v0.10.0 was tagged but built no release binaries. It is now pinned to
  v4.1.2 by commit. The code is unchanged from v0.10.0.

# v0.10.0

- Add `esec export`: prints the decrypted variables of a `.env` or `.ejson`
  file as sorted `NAME=value` lines, without the public key, for tools such as
  `fly secrets import` and `gh secret set -f`. Each value is written in the
  simplest form that dotenv parsers read back unchanged, and checked by
  parsing it back; if a value cannot be written, nothing is printed.
- `esec run` no longer passes the public key to the child process.
  `ESEC_PUBLIC_KEY` leaked from `.env` files and `_ESEC_PUBLIC_KEY` from
  `.ejson` files.
- `esec run` now rejects `.env` names that are not valid identifiers, as it
  already did for `.ejson`.
- Add `esec.EnvVars`, which `run` and `export` share. `EjsonToEnv` now also
  leaves out `_ESEC_PUBLIC_KEY`.
- Update dependencies (`golang.org/x/crypto` v0.58.0, `x/sys` v0.49.0,
  `x/term` v0.47.0) and GitHub Actions (checkout v7, setup-go v7,
  cosign-installer v4, goreleaser-action v7.3.0, attest-build-provenance
  v4.2.2).
- CI now runs golangci-lint v2.15.0, pinned in `mise.toml` as well.

# v0.9.0

- Read sealed keyring files (`ESEC-SEALED-KEYRING-V1`), encrypted with
  XChaCha20-Poly1305 under a per-machine cache key and bound to their file
  name. Plain keyrings keep working unchanged. A sealed keyring whose cache key
  is unavailable fails with an error naming the file, never "key not found".
- Add `pkg/secretstore` with OS keychain, TPM (`systemd-creds`), 0600 file,
  and Linux kernel keyring backends. The backend is recorded in
  `secret-store.toml` and shared with esec-vault; `ESEC_SECRET_STORE`
  overrides it.
- Add `pkg/keyringfile`, the single implementation of the sealed format.
- `keygen --save` keeps an existing keyring's form and seals new keyrings when
  `seal_keyrings = true`.
- Add the hidden `esec capabilities` command so tools can check for
  sealed-keyring support before sealing.

# v0.8.1

- Add step-by-step project, environment, and subfolder guides in simplified
  technical English, including key lookup rules and shared-key layouts.
- Update the release workflow to GoReleaser action v7.2.1 and provenance
  attestation action v4.1.0.
- Fix workflow shell quoting and preserve Markdown spacing in release notes.

# v0.8.0

- `keygen --save --env <name> [--project org/repo]` stores private keys atomically
  in the global store and prints only the public key; existing keys are preserved.
- Respect `ESEC_VAULT_HOME` for the default global keyring directory.
- Notify the vault daemon after saving keys; share kernel-managed writer locks
  with esec-vault so process crashes cannot leave stale lock ownership.

# v0.7.0

Monorepo support: component-scoped environments and public-key key lookup.

- Dotted environment names: `esec decrypt registry.production -f .env` resolves
  `.env.registry.production`; any `.<format>[.<component>...].<env>` naming works
- Key lookup now tries, per location (env vars, then each keyring in priority order):
  `ESEC_PRIVATE_KEY_<FULL_SUFFIX>` (dots become underscores) → `ESEC_PRIVATE_KEY_<LAST_SEGMENT>`
  → `ESEC_PRIVATE_KEY_<file public key hex>`; the file's embedded public key is ground truth,
  so any file naming scheme works and key rotation needs no renames
- Pubkey-keyed entries are validated: a private key that doesn't match its public key errors loudly
- Per-key fallthrough across keyring locations (repo-local → global project → global default);
  previously an existing keyring missing the key was terminal
- `.esec-project` discovery stops at the git repository root — a parent directory's project
  file no longer leaks into repos that lack their own
- Project identifiers may include path segments for subprojects: `org/repo/services/registry`
- New exported helpers: `KeySuffixes`, `ResolveKey`, `ExtractPublicKey`,
  `crypto.PublicFromPrivate`

# v0.6.0

Global keyring store and esec-vault foundation:

- Add global keyring store: after the repo-local `.esec-keyring`, key lookup falls back to
  `~/.config/esec/keyrings/<org>_<repo>.keyring` (project from `.esec-project`) and
  `~/.config/esec/keyrings/default.keyring`; override the directory with `ESEC_KEYRING_DIR`
- Add git-style subcommand passthrough: `esec <x>` runs `esec-<x>` from PATH when `<x>` is not a
  builtin command (e.g. `esec vault` → `esec-vault`)
- Add `pkg/crypto` helpers `SealAnonymous`/`OpenAnonymous` (NaCl sealed boxes) and `DeriveKey` (HKDF)
- Add `pkg/projectfile` for reading and writing `.esec-project` files

# v0.5.0

CLI usability and conventions overhaul:

- Fix `--dry-run` encrypting files in place instead of printing to stdout (file is no longer modified)
- Fix `esec run` failing in non-TTY environments (CI pipelines, redirected stdio)
- Fix short flag collision: `--dry-run` is now `-n`; `-d` consistently means `--key-dir`
- Add `--output/-o` flag to `encrypt` for writing encrypted output to a separate file
- Add global `--quiet/-q` flag to suppress status output
- Add `ESEC_DEBUG`, `ESEC_FORMAT` and `ESEC_KEY_DIR` environment variable support for flags
- Status messages now go to stderr, keeping stdout clean for piping
- `decrypt` writes byte-accurate output (no extra trailing newline)
- `run` propagates the child process exit code and exits 130 on SIGINT
- Library logging now uses the CLI's logger; keyring permission warnings match CLI log format
- `--version` shows commit and build date; add Windows release builds
- Fix error message wrapping (`%w`) and remove "error:" stutter

# v0.3.0

Added options to the decrypt from embed function.

# v0.0.7

Fix version build flags

# v0.0.6

Docs update

# v0.0.5

# v0.0.4

Add version flag to the CLI

# v0.0.3

Some code cleanup and better docs
