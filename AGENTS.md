# HIRI Directory project guidance

## Product constraints

- Keep the directory browser-only and deployable as static assets on GitHub Pages.
- Do not introduce a required application server, database, account system, or background worker.
- Read HIRI Export Package v1 data from IPFS addresses supplied through `#/ipfs/<CID>`.
- Treat IPFS gateways as byte transports only. Never infer authorship or endorsement from a successful fetch.
- Verify package entry hashes, the self-certifying authority, the signed Key Document, key lifecycle status, manifest signatures, chain links, and content bytes before rendering records as verified.
- Distinguish cryptographic control of a package key from real-world identity or institutional authorization.
- Preserve publisher-supplied authorization notices in the interface.

## Development expectations

- Use Node.js 22.13 or newer.
- Install dependencies with `npm ci`.
- Run `npm run lint` and `npm test` before committing.
- Preserve `.openai/hosting.json`, the Vite/Vinext architecture, and the GitHub Pages build configuration.
- Keep unrelated changes out of commits.

## GitHub target

- Repository: `https://github.com/Skreen5hot/HIRI-Directory`
- For this handoff, create or use branch `agent/hiri-lifecycle-verification`.
- Inspect the remote repository before merging or replacing existing files.
- Open a draft pull request unless the user explicitly requests a direct default-branch push.
