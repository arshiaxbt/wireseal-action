# Wireseal AI PR Review Action

Automated, **`$0.00` verified Pull Request code reviews** powered by [Wireseal](https://wireseal.dev) — with **RAM-only `:redact` secret scrubbing**, optional fail-closed **`:zdr` Zero-Data-Retention**, automatic `402`/`429` multi-provider failover (`wireseal/never-stop`), and **offline Ed25519 receipt verification** built directly into the action.

- **Zero runtime dependencies** (pure Node 20+ native `fetch` & `node:crypto`)
- **Idempotent comments** (updates a single review comment in-place on new commits instead of spamming)
- **Fork-safe** (writes to GitHub Job Summary cleanly when fork PRs have read-only `GITHUB_TOKEN`)

## 5-Line Quickstart

1. Mint a free scoped API key at [wireseal.dev/keys](https://wireseal.dev/keys) and save it as repository secret `WIRESEAL_API_KEY`.
2. Add `.github/workflows/wireseal-review.yml`:

```yaml
name: Wireseal PR Review

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - name: Review Pull Request at $0.00
        uses: arshiaxbt/wireseal-action@v1
        with:
          wireseal-api-key: ${{ secrets.WIRESEAL_API_KEY }}
```

## Private Repo Example (Fail-Closed `:zdr` + Fail on Critical)

```yaml
      - name: Strict ZDR Security Review
        uses: arshiaxbt/wireseal-action@v1
        with:
          wireseal-api-key: ${{ secrets.WIRESEAL_API_KEY }}
          model: wireseal/auto-code:redact:compact
          zdr-only: 'true'
          fail-on-critical: 'true'
          focus: 'authentication, SSRF, SQL injection, race conditions'
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `wireseal-api-key` | *(required)* | Your `wsl_live_...` key from [wireseal.dev/keys](https://wireseal.dev/keys) |
| `model` | `wireseal/never-stop:redact:compact` | Wireseal model slug or virtual alias with composable modifiers |
| `zdr-only` | `false` | Appends `:zdr` and sends `X-Wireseal-Zdr-Only: true` (fail-closed HTTP 422 on non-ZDR pools) |
| `max-diff-chars` | `28000` | Diff budget after excluding lockfiles, build outputs, and binaries |
| `verify-receipt` | `true` | Persists and verifies the Ed25519 receipt signature offline against `/v1/jwks` |
| `fail-on-critical` | `false` | Fails the workflow if one or more `[CRITICAL]` findings are reported |
| `focus` | `""` | Optional extra focus prompt (e.g. `security, performance`) |
| `api-base-url` | `https://api.wireseal.dev/v1` | Override for self-hosted Wireseal gateways |
| `github-token` | `${{ github.token }}` | Token for posting/updating the PR comment |

## Outputs

| Output | Description |
| :--- | :--- |
| `receipt-id` | Signed Wireseal receipt ID |
| `receipt-verified` | `true` if offline Ed25519 verification against JWKS succeeded |
| `model-served` | Canonical model ID that executed the review |
| `upstream-provider` | Upstream zero-card provider pool that served the review |
| `critical-count` | Number of `[CRITICAL]` findings detected |

## License

Apache-2.0 — see [LICENSE](LICENSE).
