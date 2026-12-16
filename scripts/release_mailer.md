# Release mailer

 The script send the emails by providing changelog details for every XeKMD DKMS release to a mailing list as soon as its release PR is merged into `releases/main`.

## Why it works this way

| Constraint | Consequence |
|---|---|
| No SMTP credentials or other secrets may be stored in GitHub. | GitHub Actions cannot send email directly. |
| No self-hosted runner may be registered on this public repository. | A workflow cannot run anything on an Intel machine. |
| GitHub cannot connect into the Intel network. | Webhooks cannot notify an internal machine of a merge. |
| GitHub's own notification emails use a fixed template. | Release emails would include repository, asset, and unsubscribe sections. |

So the mailer runs on an Intel machine, **pulls** merge information from GitHub's public API, and sends its own email through the machine's local `sendmail`. Nothing needs to be added to `releases/main`, and no secrets are required.

## How it works

1. Every `--watch` interval, it asks GitHub for recently merged PRs into `releases/main`. If nothing changed, GitHub replies *304 Not Modified* and the check costs almost nothing.
2. A merged PR counts as a **release PR** only if it changes `BACKPORTS_RELEASE_TAG` in `src/versions`. This is the same value auto-tag uses, so it does not depend on PR titles.
3. It reads that release's rows from `changelog.md` at the merge commit and emails them as a table, with the PR, tag, commit, and dashboard links.
4. It records every handled PR in `~/.local/state/release-mailer/handled-prs.json`, so each release is emailed once and non-release PRs are checked once.

On first run it records all already-merged PRs without emailing them.

## Requirements

- Python 3.8+ (standard library only)
- A working local `sendmail` that can deliver to Intel mail
- Outbound HTTPS access to `api.github.com`

## Usage

Preview one release PR without sending any email any release pr:

```bash
python3 scripts/release_mailer.py --dry-run --pr <number> --to <you>@intel.com
```

Send one release PR (for example, to test delivery):

```bash
python3 scripts/release_mailer.py --pr <number> --to <you>@intel.com --from <you>@intel.com
```

Watch continuously, checking every 2 minutes:

```bash
python3 scripts/release_mailer.py --watch 120 --to <mailing-list>@intel.com --from <sender>@intel.com
```

| Option | Purpose |
|---|---|
| `--to` | Recipient; repeat for several. Required. |
| `--from` | Sender address. |
| `--watch SECONDS` | Keep running and check parsed `SECONDS`. Without it, check once and exit. |
| `--pr NUMBER` | Preview or send only this merged release PR. |
| `--dry-run` | Print the email instead of sending it. |
| `--repo OWNER/REPO` | Repository to watch. Default: `intel-gpu/xekmd-backports`. |
| `--sendmail PATH` | `sendmail` binary. Default: `/usr/sbin/sendmail`. |

## Running as a service

Run it from a checkout that stays on `master`, so switching branches elsewhere cannot break it.

`~/.config/systemd/user/release-mailer.service`:

```ini
[Unit]
Description=Xe KMD DKMS release mailer

[Service]
ExecStart=/path/to/xekmd-backports/scripts/release_mailer.py --watch 120 --to <mailing-list>@intel.com --from <sender>@intel.com
Restart=always

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now release-mailer
loginctl enable-linger "$USER"            # keep running after logout
journalctl --user -u release-mailer -f    # follow the log
```

## Notes

Without a token, GitHub allows 60 API requests per hour per IP. An idle check uses one request; a release PR uses a few more. Keep `--watch` at **120 seconds or more** unless `GITHUB_TOKEN` is set, which raises the limit and makes unchanged checks free.
