# HIRI Global Directory — Codex handoff

## Current outcome

This package contains the tested source for the browser-only HIRI Global Directory.

- Live site: <https://hiri-global-directory.aarondancing.chatgpt.site>
- Verified test route: <https://hiri-global-directory.aarondancing.chatgpt.site/#/ipfs/bafkreigwjw73wtfalktkjnowg6ntczxbp2xx6aacvlfw2wsaacbr7u656e>
- IPFS CID: `bafkreigwjw73wtfalktkjnowg6ntczxbp2xx6aacvlfw2wsaacbr7u656e`
- Source checkpoint: `b057454f0fd1828afdb89db6e697cb79a7f73803`
- GitHub target: <https://github.com/Skreen5hot/HIRI-Directory>

The test package resolves to three records:

1. St. George Orthodox Church
2. V. Rev. Jason Vansuch
3. St. George Orthodox Church Bookstore

The UI correctly labels the material as a demonstration signed by a generated sample authority, not an authorized parish publication.

## Open this as a desktop Codex project

1. Extract the ZIP into a stable folder, such as `Documents\\HIRI-Directory`.
2. In the ChatGPT desktop app, switch to **Codex**.
3. Open **Projects**, create a local project, and add the extracted `HIRI-Directory-Codex-2026-08-14` folder.
4. If the project has more than one folder, make this folder primary.
5. Start a new Codex chat in the project and say: `Read AGENTS.md and HANDOFF.md, then prepare this project for the GitHub target without overwriting unrelated remote work.`

The primary project folder gives Codex the default working directory for Git operations and automatic discovery of `AGENTS.md`.

## Verification implemented

The browser performs these checks before displaying a verified directory:

- Decodes every export-package entry and recomputes its raw SHA-256 address.
- Derives the `key:ed25519` authority from the 32-byte genesis public key.
- Locates the exact `keyDocumentHash` entry and validates it as a HIRI Key Document.
- Verifies the authority-anchored version 1 Key Document signature.
- Resolves the manifest signing key through active, rotated, or revoked lifecycle data.
- Enforces proof purpose and applicable lifecycle timestamps.
- Verifies every Ed25519/JCS manifest signature.
- Validates manifest-chain identity, version ordering, branch, depth, and genesis links.
- Confirms current content hash, size, JSON format, and named directory records.

## Local setup

Use Node.js 22.13 or newer.

```sh
npm ci
npm run dev
```

Open the local URL shown by the development server and append:

```text
#/ipfs/bafkreigwjw73wtfalktkjnowg6ntczxbp2xx6aacvlfw2wsaacbr7u656e
```

Validation:

```sh
npm run lint
npm test
```

The lifecycle fixture is stored at `examples/st-george-buffalo.hiri-package.json`. Its generator is stored beside it.

## GitHub publishing task for Codex

1. Inspect `Skreen5hot/HIRI-Directory` before changing it.
2. Reconcile this package with any existing repository content; do not silently overwrite unrelated work.
3. Create or use `agent/hiri-lifecycle-verification`.
4. Run the validation commands above.
5. Commit the intended project files.
6. Push the branch and open a draft pull request into the repository's default branch.

Suggested commit and pull-request title:

```text
Add lifecycle-aware HIRI directory reader
```
