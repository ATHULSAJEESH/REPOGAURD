"""Tests for GitHub URL validation, SSRF guards, and mocked GitHub REST API ingestion."""

from __future__ import annotations

import json

import httpx
import pytest

from core.ingestion.github import (
    GitHubValidationError,
    fetch_github_repository,
    validate_github_repo_url,
)
from core.models import ScanCompleteness


def test_valid_github_urls() -> None:
    p1 = validate_github_repo_url("https://github.com/octocat/Hello-World")
    assert p1.owner == "octocat"
    assert p1.repo == "Hello-World"
    assert p1.canonical_url == "https://github.com/octocat/Hello-World"

    p2 = validate_github_repo_url("  https://github.com/org-name/repo.name.git  ")
    assert p2.owner == "org-name"
    assert p2.repo == "repo.name"
    assert p2.canonical_url == "https://github.com/org-name/repo.name"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://github.com/owner/repo",
        "https://evil.com/owner/repo",
        "https://127.0.0.1/owner/repo",
        "https://localhost/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com/owner/repo?tab=readme",
        "https://github.com/owner/repo#section",
        "https://github.com/owner",
        "https://github.com/owner/repo/tree/main",
        "https://github.com/../repo",
        "file:///etc/passwd",
        "https://github.com:8443/owner/repo",
    ],
)
def test_reject_invalid_or_ssrf_github_urls(bad_url: str) -> None:
    with pytest.raises(GitHubValidationError):
        validate_github_repo_url(bad_url)


def test_github_ingestion_success_mocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.github.com/repos/acme/safe-tool":
            return httpx.Response(
                200,
                json={
                    "description": "Safe demo repo",
                    "created_at": "2023-01-10T00:00:00Z",
                    "default_branch": "main",
                    "stargazers_count": 120,
                    "forks_count": 18,
                    "open_issues_count": 2,
                    "subscribers_count": 10,
                    "license": {"spdx_id": "MIT"},
                    "owner": {"type": "Organization"},
                },
            )
        if url == "https://api.github.com/users/acme":
            return httpx.Response(
                200,
                json={"created_at": "2020-01-01T00:00:00Z", "followers": 50, "public_repos": 12},
            )
        if url.startswith("https://api.github.com/repos/acme/safe-tool/commits?"):
            return httpx.Response(
                200,
                json=[
                    {
                        "sha": "abcdef1234567890",
                        "commit": {
                            "author": {"name": "Alice", "date": "2025-02-01T00:00:00Z"},
                            "verification": {"verified": True, "reason": "valid"},
                            "message": "Initial safe commit",
                        },
                    }
                ],
            )
        if url == "https://api.github.com/repos/acme/safe-tool/commits/abcdef1234567890":
            return httpx.Response(
                200,
                json={"stats": {"additions": 25, "deletions": 0}, "files": [{"filename": "README.md"}]},
            )
        if url.startswith("https://api.github.com/repos/acme/safe-tool/contributors"):
            return httpx.Response(200, json=[{"login": "alice"}, {"login": "bob"}])
        if url.startswith("https://api.github.com/repos/acme/safe-tool/releases"):
            return httpx.Response(200, json=[{"tag_name": "v1.0.0", "name": "v1.0.0"}])
        if url == "https://api.github.com/repos/acme/safe-tool/git/trees/main?recursive=1":
            return httpx.Response(
                200,
                json={
                    "truncated": False,
                    "tree": [{"type": "blob", "path": "README.md", "size": 30}],
                },
            )
        if url == "https://raw.githubusercontent.com/acme/safe-tool/main/README.md":
            return httpx.Response(200, content=b"# Safe Tool\nA clean utility.\n")
        return httpx.Response(404, json={"message": "Not found"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = fetch_github_repository("https://github.com/acme/safe-tool", client=client)
    assert res.completeness == ScanCompleteness.COMPLETE
    assert res.metadata.identity == "acme/safe-tool"
    assert res.metadata.stars == 120
    assert len(res.files) == 1
    assert res.files[0].path == "README.md"


def test_github_rate_limit_marks_failed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1700000000"},
            json={"message": "API rate limit exceeded"},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = fetch_github_repository("https://github.com/acme/rate-limited", client=client)
    assert res.completeness == ScanCompleteness.FAILED
    assert any("rate limit" in e.lower() for e in res.errors)
