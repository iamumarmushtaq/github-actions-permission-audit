# github-actions-permission-audit

[![CI](https://github.com/iamumarmushtaq/github-actions-permission-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/github-actions-permission-audit/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/github-actions-permission-audit/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/github-actions-permission-audit) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Audit GitHub Actions workflows for over-privileged tokens, pwn requests, script injection and unpinned actions.**

Reads your workflow YAML files with a small built-in parser and checks them for the mistakes behind most real GitHub Actions compromises: tokens with more write access than the job needs, `pull_request_target` workflows that run code from a fork, and untrusted text such as issue titles pasted straight into shell scripts. Every finding has a file, line, job and a concrete fix, and `--format sarif` produces a file you can upload to GitHub code scanning.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 github_actions_permission_audit.py examples/workflows
```

More ways to use it:

```bash
python3 github_actions_permission_audit.py                                # .github/workflows
python3 github_actions_permission_audit.py path/to/workflows ci.yml       # folders or files
python3 github_actions_permission_audit.py --json                         # machine-readable
python3 github_actions_permission_audit.py --format sarif > actions.sarif # for code scanning
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/github-actions-permission-audit` and run `github-actions-permission-audit`.

## Sample output

```console
$ python3 github_actions_permission_audit.py examples/workflows
Audited 4 workflow file(s), 5 job(s): 18 findings (5 high, 7 medium, 2 low, 4 info)

examples/workflows/ci-hardened.yml  clean

examples/workflows/issue-triage.yml
  L10   medium triage  self-hosted-public    self-hosted runner on issue_comment, issues; outside contributors can run code on your machine
                                             fix: use GitHub-hosted runners for public triggers or require approval for fork runs
  L13   low    triage  unused-write          contents: write, but no step looks like it needs it (heuristic)
                                             fix: remove contents: write or lower it to contents: read
  L18   high   triage  script-injection      ${{ github.event.issue.title }} is attacker-controlled and pasted straight into shell code
                                             fix: set env: ISSUE_TITLE: ${{ github.event.issue.title }} on the step and use "$ISSUE_TITLE" instead
  L19   medium triage  unpinned-action       actions/github-script is pinned to a tag 'v7', which can be moved to other code
                                             fix: pin actions/github-script@<40-character commit SHA> # v7
  L22   high   triage  script-injection      ${{ github.event.comment.body }} is attacker-controlled and pasted straight into JavaScript code
                                             fix: set env: COMMENT_BODY: ${{ github.event.comment.body }} on the step and use process.env.COMMENT_BODY instead

examples/workflows/pr-preview.yml
  L3    info   -        privileged-trigger    pull_request_target runs with secrets and a write-capable token even for fork pull requests
                                              fix: never build or run pull request code in this workflow
  L7    high   -        write-all             permissions: write-all gives every job write access to everything
                                              fix: use 'permissions: contents: read' and add specific write scopes to the jobs that need them
  L13   medium preview  unpinned-action       actions/checkout is pinned to a tag 'v4', which can be moved to other code
                                              fix: pin actions/checkout@<40-character commit SHA> # v4
  L13   info   preview  checkout-credentials  the token stays in .git/config for the rest of the job
                                              fix: add with: persist-credentials: false
  L15   high   preview  pwn-request           checks out the pull request head (${{ github.event.pull_request.head.sha }}) in a pull_request_target workflow; PR code runs with secrets and a write token
                                              fix: use on: pull_request for building PR code, or split into an unprivileged build and a privileged workflow that only reads its artifacts
  L21   high   preview  script-injection      ${{ github.event.pull_request.title }} is attacker-controlled and pasted straight into shell code
                                              fix: set env: PULL_REQUEST_TITLE: ${{ github.event.pull_request.title }} on the step and use "$PULL_REQUEST_TITLE" instead

examples/workflows/release.yml
  L6    medium -        top-level-write       workflow-wide write scopes (contents, packages) apply to every job
                                              fix: set 'contents: read' at the top and move write scopes into the jobs that need them
  L12   medium build    unpinned-action       example-org/shared-workflows/.github/workflows/build.yml is pinned to a branch 'main', which can be moved to other code
                                              fix: pin example-org/shared-workflows/.github/workflows/build.yml@<40-character commit SHA>
  L13   info   build    secrets-inherit       secrets: inherit passes every secret to the called workflow
                                              fix: pass only the secrets it uses
  L20   low    publish  unused-write          id-token: write, but no step looks like it needs it (heuristic)
                                              fix: remove id-token: write
  L22   medium publish  unpinned-action       actions/checkout is pinned to a tag 'v4', which can be moved to other code
                                              fix: pin actions/checkout@<40-character commit SHA> # v4
  L22   info   publish  checkout-credentials  the token stays in .git/config for the rest of the job
                                              fix: add with: persist-credentials: false
  L23   medium publish  unpinned-action       softprops/action-gh-release is pinned to a tag 'v2', which can be moved to other code
                                              fix: pin softprops/action-gh-release@<40-character commit SHA> # v2
```

## What it checks

- No top-level `permissions:` while some job has none either, so the token falls back to the repo default (`medium`)
- `permissions: write-all` (`high`), `read-all` (`low`), and write scopes granted to every job at the top level (`medium`, `high` on privileged triggers)
- Job-level write scopes where no step looks like it needs them, using a list of known release, PR, package, OIDC and code-scanning actions and commands (`low`, heuristic)
- Pwn requests: `pull_request_target` or `workflow_run` workflows that check out the PR head (`ref: ${{ github.event.pull_request.head.sha }}` and friends) or run `gh pr checkout` (`high`)
- Script injection: attacker-controlled `${{ github.event.* }}` values (issue, PR, comment, review and discussion titles and bodies, head refs, commit messages and authors, page names) inside `run:` or `actions/github-script` code (`high`)
- Actions and reusable workflows not pinned to a 40-character commit SHA (`medium`), `actions/checkout` without `persist-credentials: false` (`info`), `secrets: inherit` (`info`), and self-hosted runners on public triggers such as `pull_request` or `issue_comment` (`medium`)

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No high-severity findings |
| `1` | At least one high-severity finding |
| `2` | No workflow files found, a path does not exist, or no file could be parsed |

## Scope

Reads workflow files only and never contacts GitHub. The YAML parser covers what workflows use (block maps and lists, inline `{}`/`[]`, `|` and `>` blocks); anchors and other rare YAML features are not supported. The sample workflows live in `examples/workflows/`, not `.github/workflows/`, so GitHub never runs them.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
