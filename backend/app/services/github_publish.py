"""GitHub REST API publisher: report vulnerabilities + corrected code via Issue or Pull Request."""
from __future__ import annotations

import base64
from typing import Iterable, Mapping

import httpx

from .git_service import IngestionError, parse_github_url

GITHUB_API = "https://api.github.com"


class GitHubPublishError(Exception):
    """Raised when publishing an Issue or Pull Request to GitHub fails."""


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _build_markdown_body(
    *,
    project_name: str,
    findings: Iterable[Mapping[str, object]],
    corrected_files: Iterable[Mapping[str, object]],
) -> str:
    finding_list = list(findings)
    file_list = list(corrected_files)

    lines = [
        f"## Quantum Shield Security Report — `{project_name}`",
        "",
        f"Detected **{len(finding_list)}** quantum-vulnerable or weak cryptographic pattern(s) with suggested NIST PQC / modern fixes.",
        "",
        "### Detected Vulnerabilities",
        "| File | Line | Algorithm | Severity | Suggested Replacement |",
        "|---|---:|---|---|---|",
    ]
    for f in finding_list[:30]:
        lines.append(
            f"| `{f.get('file_path', '')}` | {f.get('line_number', 0)} | "
            f"{f.get('algorithm', '')} | {str(f.get('severity', '')).upper()} | {f.get('suggested_pqc', '')} |"
        )

    lines.extend(["", "### Corrected Code & Patches"])
    for cf in file_list[:10]:
        fp = str(cf.get("file_path", ""))
        diff = str(cf.get("patch_diff", ""))
        corrected = str(cf.get("corrected_code", ""))
        if diff.strip():
            lines.extend([
                f"#### `{fp}` (Diff)",
                "```diff",
                diff.rstrip(),
                "```",
            ])
        if corrected.strip():
            lines.extend([
                f"<details><summary>Full corrected code for <code>{fp}</code></summary>",
                "",
                "```",
                corrected.rstrip()[:8000],
                "```",
                "</details>",
                "",
            ])

    body = "\n".join(lines)
    return body[:60000]


def send_to_github(
    *,
    project_id: int,
    project_name: str,
    repo_url: str,
    github_token: str,
    action: str,
    findings: list[dict],
    corrected_files: list[dict],
    base_branch: str = "main",
    title: str | None = None,
) -> dict:
    """Create a GitHub Issue or Pull Request containing vulnerabilities and corrected code."""
    try:
        owner, repo = parse_github_url(repo_url)
    except IngestionError as exc:
        raise GitHubPublishError(str(exc)) from exc

    token = github_token.strip()
    if not token:
        raise GitHubPublishError("A GitHub Personal Access Token is required.")

    headers = _headers(token)
    full_repo = f"{owner}/{repo}"
    issue_title = title or f"Quantum Shield: PQC Vulnerability Report & Fixes for {project_name}"
    body = _build_markdown_body(
        project_name=project_name,
        findings=findings,
        corrected_files=corrected_files,
    )

    with httpx.Client(base_url=GITHUB_API, headers=headers, timeout=20.0) as client:
        if action == "issue":
            resp = client.post(
                f"/repos/{owner}/{repo}/issues",
                json={"title": issue_title, "body": body},
            )
            if resp.status_code not in (200, 201):
                detail = resp.json().get("message", resp.text) if resp.text else resp.status_code
                raise GitHubPublishError(f"GitHub Issue creation failed ({resp.status_code}): {detail}")
            data = resp.json()
            return {
                "action": "issue",
                "repo": full_repo,
                "url": data["html_url"],
                "branch": None,
                "files_pushed": 0,
                "message": f"Created GitHub Issue #{data.get('number')} on {full_repo}.",
            }

        # Action == "pr": resolve target repo permissions (fork if user cannot push directly)
        repo_resp = client.get(f"/repos/{owner}/{repo}")
        if repo_resp.status_code != 200:
            raise GitHubPublishError(f"Cannot access {full_repo} ({repo_resp.status_code}). Check URL and token.")
        repo_meta = repo_resp.json()
        actual_base = base_branch or repo_meta.get("default_branch", "main")
        can_push = bool((repo_meta.get("permissions") or {}).get("push"))

        head_owner = owner
        if not can_push:
            fork_resp = client.post(f"/repos/{owner}/{repo}/forks")
            if fork_resp.status_code not in (200, 201, 202):
                raise GitHubPublishError(
                    f"No push access to {full_repo} and fork failed ({fork_resp.status_code}). Try sending a GitHub Issue instead."
                )
            fork_meta = fork_resp.json()
            head_owner = (fork_meta.get("owner") or {}).get("login") or head_owner

        # Resolve base commit SHA
        ref_resp = client.get(f"/repos/{owner}/{repo}/git/ref/heads/{actual_base}")
        if ref_resp.status_code != 200:
            raise GitHubPublishError(f"Base branch '{actual_base}' not found on {full_repo}.")
        base_sha = ref_resp.json()["object"]["sha"]

        branch_name = f"quantum-shield/pqc-fix-{project_id}"
        create_ref = client.post(
            f"/repos/{head_owner}/{repo}/git/refs",
            json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
        )
        if create_ref.status_code not in (200, 201, 422):
            raise GitHubPublishError(
                f"Failed to create branch {branch_name} on {head_owner}/{repo} ({create_ref.status_code})."
            )

        files_pushed = 0
        for cf in corrected_files:
            file_path = str(cf.get("file_path", "")).lstrip("/")
            content_str = str(cf.get("corrected_code", ""))
            if not file_path or not content_str:
                continue

            existing_sha = None
            get_file = client.get(
                f"/repos/{head_owner}/{repo}/contents/{file_path}",
                params={"ref": branch_name},
            )
            if get_file.status_code == 200:
                existing_sha = get_file.json().get("sha")

            payload: dict[str, object] = {
                "message": f"Quantum Shield PQC fix: {file_path}",
                "content": base64.b64encode(content_str.encode("utf-8")).decode("ascii"),
                "branch": branch_name,
            }
            if existing_sha:
                payload["sha"] = existing_sha

            put_file = client.put(
                f"/repos/{head_owner}/{repo}/contents/{file_path}",
                json=payload,
            )
            if put_file.status_code in (200, 201):
                files_pushed += 1

        if files_pushed == 0:
            raise GitHubPublishError("No corrected files could be pushed to GitHub branch.")

        head_ref = branch_name if head_owner == owner else f"{head_owner}:{branch_name}"
        pr_resp = client.post(
            f"/repos/{owner}/{repo}/pulls",
            json={
                "title": issue_title,
                "head": head_ref,
                "base": actual_base,
                "body": body,
            },
        )
        if pr_resp.status_code not in (200, 201):
            detail = pr_resp.json().get("message", pr_resp.text) if pr_resp.text else pr_resp.status_code
            raise GitHubPublishError(f"Pull Request creation failed ({pr_resp.status_code}): {detail}")

        pr_data = pr_resp.json()
        return {
            "action": "pr",
            "repo": full_repo,
            "url": pr_data["html_url"],
            "branch": branch_name,
            "files_pushed": files_pushed,
            "message": f"Opened Pull Request #{pr_data.get('number')} on {full_repo} ({files_pushed} files pushed).",
        }
