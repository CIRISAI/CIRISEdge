#!/usr/bin/env python3
"""Decide which CI job sets run for this push (CIRISClient#429).

Writes to $GITHUB_OUTPUT:
  pr_jobs    "true" when the jobs that run on pull requests should run.
  main_jobs  "true" when the main-only jobs (macOS test, desktop builds) should run.
  marker     the artifact name a fully green run uploads, or "" for none.
  code       the code hash of the commit under test.

The code hash covers every tracked file except documentation that no build
or test reads. A run that went green uploads a marker artifact named after
the hash; a later push whose code hash already has a marker from this
repository skips the jobs that marker covers. So:

  * a push to main does not rebuild what a pull request's run already built
    green: the merge commit's code hash equals the tested merge commit's hash
    when main did not move in between, and differs (so it builds) when it did;
  * a push that changes only documentation runs no build;
  * a draft pull request runs the cheap checks only; the heavy jobs run once it
    is marked ready;
  * a release tag, a schedule or a manual run always runs everything.

Any error answers "run everything": the gate never hides a check.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

DOC_DIRS = ("docs/", "FSD/", "formal/")
DOC_FILES = ("LICENSE",)
# Text files whose string literals can name a documentation file they read.
READER_EXT = (".rs", ".py", ".toml", ".yml", ".yaml", ".sh", ".json")


def out(**kv):
    path = os.environ.get("GITHUB_OUTPUT")
    lines = "".join(f"{k}={v}\n" for k, v in kv.items())
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(lines)
    sys.stdout.write(lines)


def summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def is_doc(path):
    return (
        path.endswith(".md")
        or path.startswith(DOC_DIRS)
        or path in DOC_FILES
    )


def code_hash():
    entries = []
    for line in git("ls-files", "-s").splitlines():
        meta, path = line.split("\t", 1)
        entries.append((path, meta))
    docs = {p for p, _ in entries if is_doc(p)}
    # A documentation file that code reads is code: `include_str!("../x.md")`,
    # a tool opening "docs/x.md". Matched as the path followed by a closing
    # quote, so a mention in a comment does not count.
    read = set()
    for path, meta in entries:
        if path in docs or not path.endswith(READER_EXT) or meta.startswith("160000"):
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except OSError:
            continue
        for d in docs:
            if d not in read and (d + '"') in text:
                read.add(d)
    h = hashlib.sha256()
    for path, meta in sorted(entries):
        if path in docs and path not in read:
            continue
        h.update(f"{meta}\t{path}\n".encode())
    return h.hexdigest()[:40]


def green(name):
    """The id of a live marker artifact from a run of this repository, or None."""
    repo = os.environ["GITHUB_REPOSITORY"]
    raw = subprocess.run(
        [
            "gh", "api", "-X", "GET", f"repos/{repo}/actions/artifacts",
            "-f", f"name={name}", "-f", "per_page=50",
        ],
        check=True, capture_output=True, text=True,
    ).stdout
    for a in json.loads(raw).get("artifacts", []):
        run = a.get("workflow_run") or {}
        if a.get("expired"):
            continue
        # A fork's run could upload any name; only this repository's count.
        if run.get("head_repository_id") != run.get("repository_id"):
            continue
        return run.get("id")
    return None


def decide():
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    ref = os.environ.get("GITHUB_REF", "")
    if event not in ("pull_request", "push") or ref.startswith("refs/tags/"):
        return dict(pr_jobs="true", main_jobs="true", marker="", why=f"{event} {ref}: everything runs")
    code = code_hash()
    pr_name, main_name = f"ci-green-pr-{code}", f"ci-green-main-{code}"
    if event == "pull_request":
        with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            pr = json.load(f).get("pull_request") or {}
        if pr.get("draft"):
            return dict(pr_jobs="false", main_jobs="false", marker="", code=code,
                        why="draft pull request: cheap checks only; the rest runs when it is ready")
        seen = green(main_name) or green(pr_name)
        if seen:
            return dict(pr_jobs="false", main_jobs="false", marker="", code=code,
                        why=f"code {code[:12]} already went green in run {seen}")
        return dict(pr_jobs="true", main_jobs="true", marker=pr_name, code=code,
                    why=f"code {code[:12]} not built green yet")
    if ref != "refs/heads/main":
        return dict(pr_jobs="true", main_jobs="true", marker="", code=code, why=f"push to {ref}")
    seen_main = green(main_name)
    seen_pr = seen_main or green(pr_name)
    pr_jobs = "false" if seen_pr else "true"
    main_jobs = "false" if seen_main else "true"
    marker = main_name if main_jobs == "true" else ""
    why = (
        f"code {code[:12]}: pull-request jobs "
        + (f"already green in run {seen_pr}" if seen_pr else "run")
        + "; main-only jobs "
        + (f"already green in run {seen_main}" if seen_main else "run")
    )
    return dict(pr_jobs=pr_jobs, main_jobs=main_jobs, marker=marker, code=code, why=why)


def main():
    try:
        d = decide()
    except Exception as e:  # noqa: BLE001 - any failure runs everything
        d = dict(pr_jobs="true", main_jobs="true", marker="", why=f"gate could not decide ({e}); everything runs")
    why = d.pop("why")
    d.setdefault("code", "")
    out(**d)
    summary(f"**CI gate:** {why}")


if __name__ == "__main__":
    main()
