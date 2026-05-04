# 🐛 ENS Bug Reports

Public disclosure repository for ENS ecosystem bug findings submitted via Immunefi.

## Reports

| Finding | Severity | Target | Status |
|---------|----------|--------|--------|
| [Stored XSS via NFT Metadata `name` Field (HTML Document Mode)](reports/ENS-XSS-001-NFT-Metadata-Stored-XSS.md) | Critical | ens-metadata-service | Submitted |

## Report Format

Each report follows the [Immunefi Submission Format](https://docs.immunefi.com/bug-bounty-writeup-format/) and includes:

- `reports/[ID]-NAME.md` — Full submission document
- `poc/` — Standalone proof-of-concept
- `src/` — Relevant source code excerpts

## How to Reproduce

```bash
# Navigate to the finding directory
cd poc/ENS-XSS-001-NFT-Metadata-Stored-XSS

# Install dependencies
npm install

# Run the PoC
npm test
```

## Disclaimer

All findings are submitted to [Immunefi](https://immunefi.com/bug-bounty/ens/) under their responsible disclosure policy. This repo contains public-facing summaries only.
