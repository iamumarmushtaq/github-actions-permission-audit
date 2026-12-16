"""github-actions-permission-audit: audit GitHub Actions workflows for least-privilege tokens, pwn requests and script injection."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

__version__ = "0.1.0"

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
PUBLIC_TRIGGERS = {"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment",
                   "issue_comment", "issues", "discussion", "discussion_comment", "fork", "watch", "workflow_run"}
PRIVILEGED_TRIGGERS = {"pull_request_target", "workflow_run"}
UNTRUSTED = re.compile(
    r"github\.event\.(?:"
    r"issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)"
    r"|pages(?:\[[^\]]*\]|\.\*)?\.page_name|commits(?:\[[^\]]*\]|\.\*)?\.(?:message|author\.(?:email|name))"
    r"|head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|head_commit\.(?:message|author\.\w+))"
    r")|github\.head_ref")
HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref"
                      r"|github\.event\.workflow_run\.head_(?:sha|branch)|refs/pull/")
EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)

# step text that suggests a job really needs a write scope (a heuristic, so the finding is only "low")
NEEDS = {
    "contents": r"action-gh-release|release-action|create-release|semantic-release|changesets/action|git push|gh release"
                r"|create-pull-request|git-auto-commit|add-and-commit|pages-deploy-action|gh-pages|release-please|goreleaser",
    "pull-requests": r"github-script|gh pr |create-pull-request|sticky-pull-request-comment|comment-pull-request|labeler|auto-approve"
                     r"|dependabot/fetch-metadata|reviewdog",
    "issues": r"github-script|gh issue |actions/stale|labeler|create-issue|issue-ops",
    "packages": r"ghcr\.io|docker push|docker/build-push-action|npm publish|gradle publish|mvn deploy|dotnet nuget push",
    "id-token": r"configure-aws-credentials|google-github-actions/auth|azure/login|cosign|gh-action-pypi-publish"
                r"|actions/attest|slsa-framework|sigstore|vault-action|oidc|scorecard-action",
    "pages": r"actions/deploy-pages",
    "security-events": r"codeql-action|upload-sarif|scorecard-action|trivy|snyk|semgrep",
    "checks": r"test-reporter|junit-report|check-run|checks-action",
    "statuses": r"commit-status|set-status|statuses",
    "deployments": r"deployment|deploy",
    "attestations": r"actions/attest",
    "actions": r"gh run |gh workflow |delete-workflow-runs|cache",
}
NEEDS_ANY = re.compile(r"gh api ", re.I)


# ---------------------------------------------------------------- tiny YAML subset parser

class YMap(dict):
    """A mapping that remembers the line of each key and the first line of block scalars."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: dict[str, int] = {}
        self.block: dict[str, int] = {}


class YList(list):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[int] = []


class YamlError(ValueError):
    pass


def _strip_comment(s: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            if i == 0 or s[i - 1] in " :[{,-":
                quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _tokens(text: str) -> list[dict]:
    raw = text.replace("\t", "  ").splitlines()
    toks: list[dict] = []
    i = 0
    while i < len(raw):
        line = raw[i]
        content = _strip_comment(line).strip()
        if not content or content in ("---", "...") or content.startswith("%"):
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        tok = {"indent": indent, "line": i + 1, "text": content, "block": None}
        if re.search(r"(^|:\s|^-\s+)[|>][-+0-9]*$", content):
            body, j = [], i + 1
            while j < len(raw) and (not raw[j].strip() or len(raw[j]) - len(raw[j].lstrip(" ")) > indent):
                body.append(raw[j])
                j += 1
            while body and not body[-1].strip():
                body.pop()
            pad = min((len(b) - len(b.lstrip(" ")) for b in body if b.strip()), default=0)
            fold = content.rstrip("-+0123456789").endswith(">")
            text_ = "\n".join(b[pad:] for b in body)
            tok["block"] = (re.sub(r"(?<!\n)\n(?!\n)", " ", text_) if fold else text_, i + 2)
            i = j
        else:
            i += 1
        toks.append(tok)
    return toks


def _scalar(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s


def _split_flow(s: str) -> list[str]:
    parts, depth, quote, cur = [], 0, None, ""
    for ch in s:
        if quote:
            quote = None if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts]


def _flow(s: str, line: int):
    s = s.strip()
    if s.startswith("{") and s.endswith("}"):
        m = YMap()
        for part in _split_flow(s[1:-1]):
            k, _, v = part.partition(":")
            m[_scalar(k)] = _flow(v, line)
            m.lines[_scalar(k)] = line
        return m
    if s.startswith("[") and s.endswith("]"):
        lst = YList()
        for part in _split_flow(s[1:-1]):
            lst.append(_flow(part, line))
            lst.lines.append(line)
        return lst
    return _scalar(s)


def _split_key(text: str) -> tuple[str, str] | None:
    m = re.match(r"""^("[^"]*"|'[^']*'|[^\s"'#][^:]*?)\s*:(?:\s+(.*)|$)""", text)
    if not m:
        return None
    return _scalar(m.group(1)), (m.group(2) or "").strip()


def _parse(toks: list[dict], i: int, indent: int):
    if toks[i]["text"].startswith("- ") or toks[i]["text"] == "-":
        return _parse_seq(toks, i, indent)
    return _parse_map(toks, i, indent)


def _value(toks: list[dict], i: int, indent: int, rest: str, tok: dict, holder, key):
    """Parse the value that follows 'key:' (or '- '). Returns (value, next index)."""
    if tok["block"] is not None:
        if isinstance(holder, YMap):
            holder.block[key] = tok["block"][1]
        return tok["block"][0], i + 1
    if rest:
        if rest[0] in "[{":
            return _flow(rest, tok["line"]), i + 1
        return _scalar(rest), i + 1
    nxt = i + 1
    if nxt < len(toks) and (toks[nxt]["indent"] > indent or
                            (toks[nxt]["indent"] == indent and toks[nxt]["text"].startswith("-") and isinstance(holder, YMap))):
        return _parse(toks, nxt, toks[nxt]["indent"])
    return "", nxt


def _parse_map(toks: list[dict], i: int, indent: int):
    m = YMap()
    while i < len(toks) and toks[i]["indent"] == indent and not toks[i]["text"].startswith("- "):
        tok = toks[i]
        kv = _split_key(tok["text"])
        if kv is None:
            raise YamlError(f"line {tok['line']}: expected 'key: value'")
        key, rest = kv
        m.lines[key] = tok["line"]
        m[key], i = _value(toks, i, indent, rest, tok, m, key)
    if i < len(toks) and toks[i]["indent"] > indent:
        raise YamlError(f"line {toks[i]['line']}: unexpected indentation")
    return m, i


def _parse_seq(toks: list[dict], i: int, indent: int):
    lst = YList()
    while i < len(toks) and toks[i]["indent"] == indent and (toks[i]["text"].startswith("- ") or toks[i]["text"] == "-"):
        tok = toks[i]
        rest = tok["text"][1:].lstrip()
        lst.lines.append(tok["line"])
        if rest and _split_key(rest) and rest[0] not in "[{\"'":
            inner = indent + len(tok["text"]) - len(rest)
            toks[i] = {**tok, "indent": inner, "text": rest}
            value, i = _parse_map(toks, i, inner)
        else:
            value, i = _value(toks, i, indent, rest, tok, lst, None)
        lst.append(value)
    return lst, i


def parse_yaml(text: str):
    toks = _tokens(text)
    if not toks:
        return YMap()
    value, i = _parse(toks, 0, toks[0]["indent"])
    if i < len(toks):
        raise YamlError(f"line {toks[i]['line']}: could not parse this line")
    return value


# ---------------------------------------------------------------- audit

def _triggers(wf: YMap) -> set[str]:
    on = wf.get("on", wf.get("true", ""))
    if isinstance(on, str):
        return {on} if on else set()
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return set(on)
    return set()


def _writes(perms) -> list[str]:
    if isinstance(perms, str):
        return ["write-all"] if perms == "write-all" else []
    if isinstance(perms, dict):
        return [k for k, v in perms.items() if str(v).strip() == "write"]
    return []


def _step_text(steps) -> str:
    parts = []
    for s in steps if isinstance(steps, list) else []:
        if isinstance(s, dict):
            parts += [str(s.get("uses", "")), str(s.get("run", "")), json.dumps(s.get("with", {}))]
    return "\n".join(parts)


def _expr_line(m: YMap, key: str, text: str, pos: int) -> int:
    if key in m.block:
        return m.block[key] + text.count("\n", 0, pos)
    return m.lines.get(key, 0)


def audit_workflow(path: str, text: str) -> tuple[list[dict], int]:
    findings: list[dict] = []

    def add(line: int, job: str, rule: str, severity: str, message: str, fix: str) -> None:
        findings.append({"file": path, "line": line, "job": job, "rule": rule, "severity": severity,
                         "message": message, "fix": fix})

    wf = parse_yaml(text)
    if not isinstance(wf, YMap):
        raise YamlError("a workflow must be a mapping at the top level")
    jobs = wf.get("jobs")
    if not isinstance(jobs, YMap):
        raise YamlError("no jobs: section")
    triggers = _triggers(wf)
    privileged = triggers & PRIVILEGED_TRIGGERS
    top = wf.get("permissions")
    if "permissions" not in wf:
        unscoped = [j for j, body in jobs.items() if isinstance(body, dict) and "permissions" not in body]
        if unscoped:
            add(1, "-", "missing-permissions", "medium",
                f"no top-level permissions:, so {len(unscoped)} job(s) get the default token, which may be read-write",
                "add 'permissions: contents: read' at the top and grant writes per job")
    else:
        line = wf.lines["permissions"]
        if top == "write-all":
            add(line, "-", "write-all", "high", "permissions: write-all gives every job write access to everything",
                "use 'permissions: contents: read' and add specific write scopes to the jobs that need them")
        elif top == "read-all":
            add(line, "-", "read-all", "low", "read-all is broader than most workflows need", "list only the scopes you use")
        else:
            w = _writes(top)
            if w:
                add(line, "-", "top-level-write", "high" if privileged else "medium",
                    f"workflow-wide write scopes ({', '.join(w)}) apply to every job",
                    "set 'contents: read' at the top and move write scopes into the jobs that need them")
    if privileged:
        add(wf.lines.get("on", wf.lines.get("true", 1)), "-", "privileged-trigger", "info",
            f"{'/'.join(sorted(privileged))} runs with secrets and a write-capable token even for fork pull requests",
            "never build or run pull request code in this workflow")

    for job_id, job in jobs.items():
        if not isinstance(job, YMap):
            continue
        jline = jobs.lines.get(job_id, 0)
        perms = job.get("permissions")
        if perms == "write-all":
            add(job.lines["permissions"], job_id, "write-all", "high", "job has permissions: write-all",
                "list only the scopes this job needs")
        if "uses" in job:  # reusable workflow call
            _check_uses(add, job.lines["uses"], job_id, str(job["uses"]))
            if job.get("secrets") == "inherit":
                add(job.lines["secrets"], job_id, "secrets-inherit", "info",
                    "secrets: inherit passes every secret to the called workflow", "pass only the secrets it uses")
            continue
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        step_text = _step_text(steps)
        for scope in _writes(perms):
            if scope == "write-all":
                continue
            needed = re.compile(NEEDS.get(scope, r"(?!)"), re.I)
            if not needed.search(step_text) and not NEEDS_ANY.search(step_text):
                add(perms.lines.get(scope, job.lines["permissions"]), job_id, "unused-write", "low",
                    f"{scope}: write, but no step looks like it needs it (heuristic)",
                    f"remove {scope}: write" + ("" if scope == "id-token" else f" or lower it to {scope}: read"))
        runs_on = job.get("runs-on", "")
        labels = [str(x) for x in runs_on] if isinstance(runs_on, list) else [str(runs_on)]
        public = triggers & PUBLIC_TRIGGERS
        if any("self-hosted" in label for label in labels) and public:
            add(job.lines.get("runs-on", jline), job_id, "self-hosted-public", "medium",
                f"self-hosted runner on {', '.join(sorted(public))}; outside contributors can run code on your machine",
                "use GitHub-hosted runners for public triggers or require approval for fork runs")
        for idx, step in enumerate(steps):
            if not isinstance(step, YMap):
                continue
            sline = steps.lines[idx]
            uses = str(step.get("uses", ""))
            if uses:
                _check_uses(add, step.lines.get("uses", sline), job_id, uses)
            with_ = step.get("with") if isinstance(step.get("with"), YMap) else YMap()
            if uses.startswith("actions/checkout@"):
                ref = str(with_.get("ref", ""))
                if privileged and HEAD_REF.search(ref):
                    add(with_.lines.get("ref", sline), job_id, "pwn-request", "high",
                        f"checks out the pull request head ({ref.strip()}) in a {'/'.join(sorted(privileged))} workflow; "
                        "PR code runs with secrets and a write token",
                        "use on: pull_request for building PR code, or split into an unprivileged build and a "
                        "privileged workflow that only reads its artifacts")
                if str(with_.get("persist-credentials", "")).lower() != "false":
                    add(step.lines.get("uses", sline), job_id, "checkout-credentials", "info",
                        "the token stays in .git/config for the rest of the job", "add with: persist-credentials: false")
            run = step.get("run")
            if isinstance(run, str):
                if privileged and re.search(r"gh pr checkout|git fetch[^\n]*pull/|git checkout[^\n]*head", run):
                    add(step.lines.get("run", sline), job_id, "pwn-request", "high",
                        "fetches pull request code inside a privileged workflow", "build PR code only under on: pull_request")
                _check_injection(add, step, "run", run, job_id, "shell")
            if uses.startswith("actions/github-script@") and isinstance(with_.get("script"), str):
                _check_injection(add, with_, "script", with_["script"], job_id, "JavaScript")
    findings.sort(key=lambda f: (f["line"], SEVERITY_ORDER[f["severity"]]))
    return findings, len(jobs)


def _check_uses(add, line: int, job: str, uses: str) -> None:
    if uses.startswith("./"):
        return
    if uses.startswith("docker://"):
        if "@sha256:" not in uses:
            add(line, job, "unpinned-action", "medium", f"{uses} is not pinned by digest", "append @sha256:<digest>")
        return
    target, _, ref = uses.partition("@")
    if SHA40.match(ref):
        return
    what = f"tag '{ref}'" if re.match(r"^v?\d+(\.\d+)*$", ref) else f"branch '{ref}'" if ref else "no ref"
    comment = f" # {ref}" if what.startswith("tag") else ""
    add(line, job, "unpinned-action", "medium", f"{target} is pinned to a {what}, which can be moved to other code",
        f"pin {target}@<40-character commit SHA>{comment}")


def _check_injection(add, holder: YMap, key: str, text: str, job: str, lang: str) -> None:
    for m in EXPR.finditer(text):
        hit = UNTRUSTED.search(m.group(1))
        if hit:
            var = re.sub(r"[^A-Za-z0-9]+", "_", ".".join(re.sub(r"\[[^\]]*\]|\.\*", "", hit.group(0)).split(".")[-2:])).upper()
            use = f"process.env.{var}" if lang == "JavaScript" else f'"${var}"'
            add(_expr_line(holder, key, text, m.start()), job, "script-injection", "high",
                f"${{{{ {hit.group(0)} }}}} is attacker-controlled and pasted straight into {lang} code",
                f"set env: {var}: ${{{{ {hit.group(0)} }}}} on the step and use {use} instead")


def collect(paths: list[str]) -> list[str]:
    files: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            files += [os.path.join(p, f) for f in sorted(os.listdir(p)) if f.endswith((".yml", ".yaml"))]
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise OSError(f"{p}: no such file or directory")
    return files


def audit_paths(paths: list[str]) -> dict:
    findings: list[dict] = []
    errors: list[str] = []
    jobs = 0
    files = collect(paths)
    for path in files:
        try:
            with open(path, encoding="utf-8") as fh:
                f, n = audit_workflow(path, fh.read())
            findings += f
            jobs += n
        except (YamlError, UnicodeDecodeError) as exc:
            errors.append(f"{path}: {exc}")
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER}
    return {"files": files, "jobs": jobs, "counts": counts, "findings": findings, "errors": errors}


# ---------------------------------------------------------------- output

RULE_HELP = {
    "missing-permissions": "Workflow has no top-level permissions block",
    "write-all": "permissions: write-all",
    "read-all": "permissions: read-all",
    "top-level-write": "Write scopes granted to every job",
    "unused-write": "Job-level write scope with no step that seems to need it",
    "privileged-trigger": "pull_request_target or workflow_run trigger",
    "pwn-request": "Privileged workflow checks out or runs pull request code",
    "script-injection": "Untrusted event data interpolated into a script",
    "unpinned-action": "Action or reusable workflow not pinned to a full commit SHA",
    "checkout-credentials": "actions/checkout keeps the token in .git/config",
    "secrets-inherit": "Reusable workflow receives every secret",
    "self-hosted-public": "Self-hosted runner reachable from public triggers",
}


def to_sarif(rep: dict) -> dict:
    rules = sorted({f["rule"] for f in rep["findings"]})
    worst = {r: min((SEVERITY_ORDER[f["severity"]] for f in rep["findings"] if f["rule"] == r)) for r in rules}
    level = {v: k for k, v in SEVERITY_ORDER.items()}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "github-actions-permission-audit", "version": __version__,
                "informationUri": "https://github.com/iamumarmushtaq/github-actions-permission-audit",
                "rules": [{"id": r, "name": r.replace("-", " ").title().replace(" ", ""),
                           "shortDescription": {"text": RULE_HELP.get(r, r)},
                           "defaultConfiguration": {"level": SARIF_LEVEL[level[worst[r]]]}} for r in rules]}},
            "results": [{
                "ruleId": f["rule"], "level": SARIF_LEVEL[f["severity"]],
                "message": {"text": f"{f['message']}. Fix: {f['fix']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f["file"].replace(os.sep, "/").removeprefix("./")},
                    "region": {"startLine": max(f["line"], 1)}}}],
            } for f in rep["findings"]],
        }],
    }


def render(rep: dict) -> str:
    counts = ", ".join(f"{n} {s}" for s, n in rep["counts"].items() if n) or "nothing to report"
    out = [f"Audited {len(rep['files'])} workflow file(s), {rep['jobs']} job(s): "
           f"{len(rep['findings'])} findings ({counts})"]
    for f in rep["files"]:
        mine = [x for x in rep["findings"] if x["file"] == f]
        out += ["", f"{f}" + ("  clean" if not mine and not any(e.startswith(f + ":") for e in rep["errors"]) else "")]
        jw = max([len(x["job"]) for x in mine] + [3])
        for x in mine:
            out.append(f"  L{x['line']:<4} {x['severity']:<6} {x['job']:<{jw}}  {x['rule']:<21} {x['message']}")
            out.append(f"  {'':<5} {'':<6} {'':<{jw}}  {'':<21} fix: {x['fix']}")
    for e in rep["errors"]:
        out += ["", f"could not parse {e}"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="github-actions-permission-audit", description=__doc__)
    p.add_argument("paths", nargs="*", default=[os.path.join(".github", "workflows")],
                   help="workflow files or folders (default: .github/workflows)")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("--json", action="store_true", help="same as --format json")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        rep = audit_paths(a.paths)
    except OSError as exc:
        print(f"github-actions-permission-audit: {exc}", file=sys.stderr)
        return 2
    if not rep["files"]:
        print("github-actions-permission-audit: no .yml or .yaml workflow files found", file=sys.stderr)
        return 2
    fmt = "json" if a.json else a.format
    if fmt == "json":
        print(json.dumps(rep, indent=2))
    elif fmt == "sarif":
        print(json.dumps(to_sarif(rep), indent=2))
    else:
        print(render(rep))
    if rep["errors"] and len(rep["errors"]) == len(rep["files"]):
        return 2
    return 1 if rep["counts"]["high"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
