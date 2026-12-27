# gmi-issue-guard

A GitHub Action and CLI that check issues and comments for malware, phishing and spam. Both use [Nemotron 3.5 Decision on GMI Cloud](https://docs.gmicloud.ai/model-quickstarts/text/nvidia-nvidia-nemotron-3-5-decision-8b-bf16.md) and run on Node 24 without npm dependencies.

In this simulated issue, someone posts a fake patch. The Action deletes the reply and warns anyone who got a copy by email.

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/issue-demo.png">
  <img src="docs/issue-demo.gif" alt="A reply asks readers to disable antivirus and install patch.zip. The bot removes it and warns readers to ignore the download link in email notifications.">
</picture>

The Action starts in dry-run mode. It logs the verdict and leaves the comment alone until you set `dry-run: 'false'`. The CLI only prints the verdict.

## Try it locally

Run the CLI from the repo. It checks `--key-file PATH`, `GMI_API_KEY` and `~/.config/gmicloud/api-key` in that order.

```sh
node src/cli.mjs check --text "Try the fix at https://fix.invalid"
printf '%s\n' 'Can you share a stack trace?' | node src/cli.mjs check
node src/cli.mjs check --url 'https://github.com/owner/repo/issues/1#issuecomment-123'
```

Replace the URL with a public GitHub comment link. Run `npm link` if you want to use `gmi-issue-guard` in place of `node src/cli.mjs`.

`node src/cli.mjs demo` sends five examples to GMI, including an install guide and a fake patch. Each request can use credits. If you get HTTP 402, check your GMI balance.

To try the CLI and Action offline, run `node --test`. The tests use local HTTP servers and need no credentials.

## Set up the GitHub Action

1. Add `GMI_API_KEY` to your repository secrets.
2. Copy [example.yml](example.yml) to `.github/workflows/guard.yml`.
3. Replace `OWNER` with `Microck` and `COMMIT_SHA` with the full SHA of a commit you trust.

**Even in dry-run mode, the Action sends data to GMI.** That includes the repository name, issue title, author login, repository association and the text under review. Check whether you can share that content before enabling the workflow on a private repo.

The workflow checks new and edited issues and comments, including conversation comments on pull requests. It skips empty posts, bots and authors with write, maintain or admin access. It only reports verdicts for issue bodies.

## What gets deleted?

Someone reporting a scam might quote the same PowerShell command the scammer posted. The guard asks the model to read the surrounding text before it picks a category and estimates how likely the comment is to be malicious.

The guard always allows comments the model calls `benign`. For every other category, it uses `is_malicious` to choose an action.

| Malicious probability | What the Action does with `dry-run: 'false'` |
| --- | --- |
| Below 65% | Leaves the comment alone. |
| At least 65% but under 92% | Hides the comment as spam for review. |
| 92% or higher | Deletes the comment and warns readers that the original may still be in their email. |

Review the dry-run logs before switching to `dry-run: 'false'`. The thresholds are uncalibrated. Tune `minimize-threshold` and `delete-threshold` against examples from your repo. Severity and model confidence don't affect the verdict.

The Action reads the comment again before it acts. If someone edited or deleted it during classification, the Action skips it. An edit can still slip in between that last read and the write.

## Options

- Set `review-label` to an existing issue label to flag hidden comments for review.
- Set `triage: 'true'` to suggest `bug`, `feature`, `docs`, `question` or `other` without applying the label.
- Set `skip-bots: 'false'` to check bot posts.
- Leave `block-token` unset unless you want to block human authors after deleting their comments. The block applies across the token owner's entire GitHub account.

The Action uses the workflow token by default. See [action.yml](action.yml) for all inputs and outputs.

Both tools call `https://api.gmi-serving.com/v1/systemone` with `nvidia/NVIDIA-Nemotron-3.5-Decision-8B-BF16`. To change the model, use `GMI_MODEL` in the CLI or `model` in the Action. To change the API base, use `GMI_BASE_URL` or the Action's `gmi-base-url`. Include `/v1` and use a server you trust with your API key.

Inspired by [Vendicated/issue-malware-guard](https://github.com/Vendicated/issue-malware-guard). [MIT](LICENSE).
