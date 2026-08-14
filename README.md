# HIRI Global Directory

A static, browser-only directory that reads a HIRI Export Package v1 from IPFS,
verifies it locally, and renders its current JSON-LD content as a searchable
human directory.

## URL contract

Append the canonical IPFS address to the page fragment:

```text
https://<owner>.github.io/<repository>/#/ipfs/<CID>/<optional-path>
```

The fragment route is intentional. GitHub Pages always returns the same static
page, while the browser receives the complete CID and path. The input also
accepts a bare CID, an `ipfs://` URI, or an HTTP gateway URL containing
`/ipfs/`.

When a CID points to an IPFS directory rather than a file, the reader tries the
root, `hiri-package.json`, and `package.json` in that order.

## Verification boundary

The reader currently accepts the JSON `HiriExportPackage` format documented in
HIRI milestone M18:

- format version `1`
- an Ed25519 authority and base64url public key
- one or more `raw-sha256` entries
- an optional authority-anchored, signed version 1 Key Document
- JCS-canonicalized `Ed25519Signature2020` manifests
- optional version-chain links
- current content in JSON or JSON-LD

Before rendering, the browser:

1. derives the HIRI authority from the 32-byte public key;
2. recomputes every package entry's SHA-256 address;
3. verifies a supplied Key Document and resolves the manifest signing key
   through active, rotated, or revoked lifecycle data;
4. verifies every manifest's JCS/Ed25519 signature;
5. validates identity, version, branch, depth, previous, and genesis chain
   invariants;
6. verifies the current content hash and byte count; and
7. extracts named records from common JSON-LD directory shapes.

Packages using URDNA2015, CID-addressed inner entries, encrypted content, or a
Key Document history beyond the supported authority-anchored version 1 profile
are rejected rather than labeled verified. That keeps the trust receipt
narrower than the full protocol and makes unsupported verification explicit.

The IPFS gateway is transport only. HIRI signatures and hashes establish the
directory's authorship and integrity. Successfully loaded packages are cached
locally so a previously visited directory can reopen offline.

## GitHub Pages

The workflow in `.github/workflows/deploy-pages.yml` builds a standalone Vite
bundle and publishes `gh-pages/`. Enable GitHub Pages with **GitHub Actions** as
the source, then push to `main`.

```bash
npm ci
npm run build:pages
```

No server runtime, database, account system, environment variable, or API key
is required.

## Development

The same React directory component is used by both the static GitHub Pages
build and the local/Sites development surface.

```bash
npm run dev
npm run build:pages
```

HIRI Protocol concepts and compatible kernel algorithms are based on the
[HIRI Developer Guide](https://skreen5hot.github.io/HIRI/dev/developer-guide.html)
and its MIT-licensed reference implementation.
