#!/usr/bin/env python3
"""Email the changelog of each release PR merged into releases/main to a mailing list."""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from email.message import EmailMessage
from html import escape
from pathlib import Path

API = 'https://api.github.com'
BRANCH = 'releases/main'
STATE = Path.home() / '.local/state/release-mailer/handled-prs.json'
TABLE_STYLE = ('<style>table{border-collapse:collapse}'
               'th,td{border:1px solid #999;padding:4px 8px;text-align:left}</style>')


def request(path, accept='application/vnd.github+json', data=None, etag=None):
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(f'{API}{path}', data=payload, headers={'Accept': accept})
    token = os.environ.get('GITHUB_TOKEN')
    if token:
        req.add_header('Authorization', f'Bearer {token}')
    if etag:
        req.add_header('If-None-Match', etag)
    return urllib.request.urlopen(req, timeout=30)


def github(path, accept='application/vnd.github+json', data=None, raw=False):
    with request(path, accept, data) as response:
        text = response.read().decode()
    return text if raw else json.loads(text)


def merged_prs(repo, etag=None):
    """Return (recently merged PRs, ETag); PRs are None if nothing changed since etag."""
    path = (f'/repos/{repo}/pulls?state=closed&base={BRANCH}'
            '&sort=updated&direction=desc&per_page=30')
    try:
        with request(path, etag=etag) as response:
            prs = json.loads(response.read())
            etag = response.headers.get('ETag')
    except urllib.error.HTTPError as error:
        if error.code == 304:
            return None, etag
        raise
    return [pr for pr in prs if pr['merged_at']], etag


def exists(path):
    try:
        github(path)
        return True
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def tag_at(repo, ref):
    try:
        versions = github(f'/repos/{repo}/contents/src/versions?ref={ref}',
                          accept='application/vnd.github.raw+json', raw=True)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    match = re.search(r'^BACKPORTS_RELEASE_TAG="?([^"\s]+)"?\s*$', versions, re.MULTILINE)
    return match.group(1) if match else None


def release_tag(repo, pr):
    """Return the release tag a merged PR introduced, or None if it is not a release PR."""
    sha = pr['merge_commit_sha']
    parent = github(f'/repos/{repo}/commits/{sha}')['parents'][0]['sha']
    tag = tag_at(repo, sha)
    return tag if tag and tag != tag_at(repo, parent) else None


def release_rows(changelog, tag):
    rows = []
    in_patch_list = False
    in_release = False
    for line in changelog.splitlines():
        if line == '## Patch List':
            in_patch_list = True
            continue
        if not in_patch_list:
            continue
        if line.startswith('## '):
            break
        release = re.match(r'^\|\s*`(xebr_[^`]+)`\s*\|', line)
        if release:
            if in_release:
                break
            in_release = release.group(1) == tag
            if in_release:
                rows.append(line)
            continue
        if in_release and re.match(r'^\|\s*\|', line):
            rows.append(line)
        elif in_release and line and not line.startswith('|'):
            break
    return rows


def build_email(args, pr, tag):
    repo = args.repo
    commit = pr['merge_commit_sha']
    try:
        changelog = github(f'/repos/{repo}/contents/changelog.md?ref={commit}',
                           accept='application/vnd.github.raw+json', raw=True)
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        changelog = ''
    rows = release_rows(changelog, tag)
    if len(rows) < 2:
        raise ValueError(f'No changelog entries found for release {tag} (PR #{pr["number"]})')

    base = f'https://github.com/{repo}'
    tag_md = f'[{tag}]({base}/tree/{tag})' if exists(f'/repos/{repo}/git/ref/tags/{tag}') else tag
    merged = datetime.fromisoformat(pr['merged_at'].replace('Z', '+00:00')).astimezone()
    title = f'Xe KMD DKMS Release {tag}'
    markdown = (
        f'**Tag:** {tag_md} · **Commit:** [{commit[:7]}]({base}/commit/{commit})\n\n'
        'Hi Team,\n\n'
        f'The release PR for **{tag}** has been merged into `{BRANCH}` '
        f'at {merged:%d %b %Y, %I:%M %p %Z}.\n\n'
        f'**Changes in this release (PR [#{pr["number"]}]({pr["html_url"]}))**\n\n'
        '| Release version | Source | SHA | Commit header |\n|---|---|---|---|\n'
        + '\n'.join(rows) + '\n\n'
        f'Please visit the [Xe KMD Release Dashboard]({args.dashboard_url}) '
        'for **Quick Build details**.\n\n'
        '**Note:** Corresponding Quick Build details for the above release will take '
        'around 30 minutes to be reflected in the Dashboard.\n\n'
        f'Please subscribe to this mailing list via [PDL Manager]({args.pdl_url}) '
        'to get regular updates on the changelog of each DKMS release.\n'
    )
    html = github('/markdown', data={'text': markdown, 'mode': 'gfm', 'context': repo}, raw=True)
    html = re.sub(r'</?markdown-accessiblity-table>', '', html)

    message = EmailMessage()
    message['Subject'] = title
    message['To'] = ', '.join(args.to)
    if args.sender:
        message['From'] = args.sender
    message.set_content(markdown)
    message.add_alternative(
        f'<html><head>{TABLE_STYLE}</head><body>'
        f'<h2><a href="{pr["html_url"]}">{escape(title)}</a></h2>{html}</body></html>',
        subtype='html',
    )
    return message


def send(message, args):
    subprocess.run([args.sendmail, '-t', '-oi'], input=message.as_bytes(), check=True)


def save(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2))


def process(args, prs, state):
    if args.repo not in state and not args.pr and not args.dry_run:
        # First run: remember already-merged PRs so old releases are not mailed.
        state[args.repo] = sorted(pr['number'] for pr in prs)
        save(STATE, state)
        print(f'Initialized {STATE} with {len(prs)} merged PRs')
        return
    handled = set(state.get(args.repo, []))

    for pr in sorted(prs, key=lambda pr: pr['merged_at']):
        if pr['number'] in handled and not args.pr:
            continue
        tag = release_tag(args.repo, pr)
        if not tag:
            if args.pr:
                sys.exit(f'PR #{args.pr} does not change BACKPORTS_RELEASE_TAG in src/versions')
        else:
            try:
                message = build_email(args, pr, tag)
            except ValueError as error:
                if args.pr:
                    sys.exit(str(error))
                print(f'Skipped: {error}', file=sys.stderr)
                message = None
            if message and args.dry_run:
                print(message.as_string())
            elif message:
                send(message, args)
                print(f'Mail sent to {", ".join(args.to)}')
        if not args.dry_run:
            handled.add(pr['number'])
            state[args.repo] = sorted(handled)
            save(STATE, state)


def watch(args, state):
    etag = None
    print(f'Watching {args.repo} {BRANCH} every {args.watch}s')
    while True:
        try:
            prs, etag = merged_prs(args.repo, etag)
            if prs is not None:
                process(args, prs, state)
        except Exception as error:  # Keep watching through transient GitHub/network errors.
            print(f'Error: {error}', file=sys.stderr)
        time.sleep(args.watch)


def main():
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='intel-gpu/xekmd-backports')
    parser.add_argument('--to', action='append', required=True, help='recipient; repeatable')
    parser.add_argument('--from', dest='sender')
    parser.add_argument('--dashboard-url', default=os.environ.get('RELEASE_DASHBOARD_URL'),
                        help='release dashboard link; default $RELEASE_DASHBOARD_URL')
    parser.add_argument('--pdl-url', default=os.environ.get('RELEASE_PDL_URL'),
                        help='PDL Manager subscription link; default $RELEASE_PDL_URL')
    parser.add_argument('--sendmail', default='/usr/sbin/sendmail')
    parser.add_argument('--pr', type=int, help='preview or send only this merged release PR')
    parser.add_argument('--dry-run', action='store_true', help='print emails, send nothing')
    parser.add_argument('--watch', type=int, metavar='SECONDS',
                        help='keep running and check for merged release PRs every SECONDS')
    args = parser.parse_args()
    if args.watch and (args.pr or args.dry_run):
        parser.error('--watch cannot be combined with --pr or --dry-run')
    if not args.dashboard_url or not args.pdl_url:
        parser.error('set --dashboard-url and --pdl-url, '
                     'or RELEASE_DASHBOARD_URL and RELEASE_PDL_URL')

    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    if args.watch:
        watch(args, state)
    elif args.pr:
        pr = github(f'/repos/{args.repo}/pulls/{args.pr}')
        if not pr['merged_at'] or pr['base']['ref'] != BRANCH:
            sys.exit(f'PR #{args.pr} is not merged into {BRANCH}')
        process(args, [pr], state)
    else:
        process(args, merged_prs(args.repo)[0], state)


if __name__ == '__main__':
    main()
