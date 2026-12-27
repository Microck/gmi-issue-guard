# gmi-issue-guard

Check GitHub issues and comments for malware lures, phishing and spam with [Nemotron 3.5 Decision on GMI Cloud](https://docs.gmicloud.ai/model-quickstarts/text/nvidia-nvidia-nemotron-3-5-decision-8b-bf16.md). Runs on Node 24 with zero npm dependencies.

A maintainer quoting a PowerShell command and a stranger urging readers to run it can match the same regex. This guard asks the model to consider the surrounding text and return a threat category, a malicious probability and a severity score. The probability lets you choose when to hide or delete a comment. The defaults are starting points. Calibration and accuracy have not been measured.

## GitHub Action

Add `GMI_API_KEY` as a repository secret. Copy [example.yml](example.yml) to `.github/workflows/guard.yml`, replacing `OWNER` and `COMMIT_SHA` with a trusted copy of this action and its full commit SHA.

```yaml
name: Guard issues
on:
  issue_comment:
    types: [created, edited]
  issues:
    types: [opened, edited]

permissions:
  issues: write
  pull-requests: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: OWNER/gmi-issue-guard@COMMIT_SHA
        with:
          gmi-api-key: ${{ secrets.GMI_API_KEY }}
          dry-run: 'true'
```

Dry runs log the proposed verdict and probabilities without writing to GitHub. They still send the repository name, issue title, author login, association and body to GMI and can use credits. Check that sharing this content is acceptable, especially in private repositories.

The Action skips empty bodies, bots by default, and authors with write, maintain or admin access. It checks every other body, including comments on pull requests. Issue bodies are advisory only. Set `dry-run: 'false'` to enforce the policy on comments.

| Condition, checked in order | Action |
| --- | --- |
| Category is `benign` | Allow |
| `is_malicious` ≥ 0.92 | Delete and post a caution about the threat and email copies |
| `is_malicious` ≥ 0.65 | Minimize as spam for review |
| Otherwise | Allow |

Tune `minimize-threshold` and `delete-threshold` on representative examples first. Severity and model confidence do not drive enforcement. The Action reads the current comment before classification and again before a write. If it changed or disappeared, it skips the write. GitHub reads and writes are separate requests, so a last-moment edit can still race with moderation.

- `review-label` adds an existing issue label after minimization.
- `triage: 'true'` returns a suggested label (`bug`, `feature`, `docs`, `question`, `other`) without applying it.
- `skip-bots: 'false'` includes bot authors.
- `block-token` lets the token owner block a human author after deletion. This is an account-wide user block. Leave it unset to disable blocking.
- `github-token` defaults to the workflow token. See [action.yml](action.yml) for all inputs and outputs, including `verdict`, `threat-type`, `is-malicious`, `severity` and `triage-label`.

## CLI

Run directly from the checkout or use `npm link` to install the local command. Supply a key with `--key-file PATH`, `GMI_API_KEY` or `~/.config/gmicloud/api-key`, in that order. The CLI only reports decisions.

```sh
node src/cli.mjs check --text "The install guide has a broken link."
printf '%s\n' 'Can you share a stack trace?' | node src/cli.mjs check
node src/cli.mjs check --url 'https://github.com/owner/repo/issues/1#issuecomment-123'
node src/cli.mjs demo
```

Use a real public comment URL. The demo sends five requests covering install docs, a PowerShell lure, a fake fix archive, credential phishing and an unfamiliar link. HTTP 402 means the request was refused for payment. Check GMI credits before retrying.

Both entrypoints use `https://api.gmi-serving.com/v1` plus `/systemone` and model `nvidia/NVIDIA-Nemotron-3.5-Decision-8B-BF16`. Override the API base with `GMI_BASE_URL` or `gmi-base-url` and the model with `GMI_MODEL` (CLI) or `model` (Action). Use a trusted endpoint because it receives the key.

## Tests

`node --test` runs the CLI and Action against disposable local HTTP servers. No API key, GitHub account or credits required.

Inspired by [Vendicated/issue-malware-guard](https://github.com/Vendicated/issue-malware-guard). [MIT](LICENSE).
