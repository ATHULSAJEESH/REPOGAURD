"""Safe GitHub REST API & raw content ingestion with SSRF, rate-limit, and size controls."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import quote, unquote, urlparse

import httpx

from core.ingestion.safety import (
    UnsafePathError,
    compute_sha256,
    decode_text_safely,
    file_priority_score,
    sanitize_relative_path,
)
from core.models import (
    CommitSummary,
    IngestionResult,
    ReleaseSummary,
    RepoMetadata,
    ScanCompleteness,
    ScannedFile,
)

ALLOWED_GITHUB_API_HOST = "api.github.com"
ALLOWED_GITHUB_RAW_HOST = "raw.githubusercontent.com"
ALLOWED_OUTBOUND_HOSTS: frozenset[str] = frozenset(
    {ALLOWED_GITHUB_API_HOST, ALLOWED_GITHUB_RAW_HOST}
)

MAX_API_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB JSON response limit
MAX_RAW_FILE_BYTES = 512 * 1024  # 512 KB per fetched file
MAX_FILES_TO_FETCH = 60
REQUEST_TIMEOUT_SECONDS = 10.0

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


class GitHubValidationError(ValueError):
    """Raised when a supplied GitHub repository URL fails strict validation."""


@dataclass(frozen=True, slots=True)
class ParsedGitHubRepo:
    owner: str
    repo: str
    canonical_url: str


def validate_github_repo_url(raw_url: str) -> ParsedGitHubRepo:
    """Strictly validate a public GitHub repository URL and prevent SSRF / URL smuggling."""
    if not raw_url or not isinstance(raw_url, str):
        raise GitHubValidationError("Please enter a GitHub repository URL.")

    candidate = raw_url.strip()
    if any(ch.isspace() for ch in candidate):
        raise GitHubValidationError("GitHub URL must not contain whitespace.")

    parsed = urlparse(candidate)
    if parsed.scheme != "https":
        raise GitHubValidationError("Only HTTPS GitHub URLs (https://github.com/owner/repo) are permitted.")

    if parsed.username or parsed.password:
        raise GitHubValidationError("URL credentials are not permitted.")

    if parsed.hostname is None or parsed.hostname.lower() != "github.com":
        raise GitHubValidationError("Only github.com repository URLs are permitted.")

    if parsed.port is not None:
        raise GitHubValidationError("Custom ports are not permitted in GitHub URLs.")

    if parsed.query or parsed.fragment:
        raise GitHubValidationError("Query strings and fragments are not permitted in repository URLs.")

    path_parts = [p for p in parsed.path.split("/") if p]
    if len(path_parts) < 2:
        raise GitHubValidationError("URL must include both owner and repository name (https://github.com/owner/repo).")

    # Allow https://github.com/owner/repo or https://github.com/owner/repo.git
    # Reject arbitrary extra segments unless exact 2 segments
    if len(path_parts) != 2:
        raise GitHubValidationError(
            "Provide the repository root URL (https://github.com/owner/repo)."
        )

    owner = unquote(path_parts[0])
    repo = unquote(path_parts[1])
    if repo.endswith(".git"):
        repo = repo[:-4]

    if owner in (".", "..") or repo in (".", ".."):
        raise GitHubValidationError("Invalid owner or repository name.")

    if not _OWNER_REPO_RE.match(owner) or not _OWNER_REPO_RE.match(repo):
        raise GitHubValidationError("Owner or repository name contains unsupported characters.")

    canonical = f"https://github.com/{owner}/{repo}"
    return ParsedGitHubRepo(owner=owner, repo=repo, canonical_url=canonical)


def _assert_allowed_outbound_url(url: str) -> None:
    """Defense-in-depth check before every HTTP call to prevent SSRF."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Blocked non-HTTPS outbound URL: {url}")
    if parsed.hostname is None or parsed.hostname.lower() not in ALLOWED_OUTBOUND_HOSTS:
        raise ValueError(f"Blocked outbound request to unapproved host: {parsed.hostname!r}")
    if parsed.port is not None or parsed.username or parsed.password:
        raise ValueError(f"Blocked outbound URL with port or credentials: {url}")


def _bounded_get(
    client: httpx.Client,
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    max_bytes: int = MAX_API_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a bounded GET request to an allowlisted GitHub host."""
    _assert_allowed_outbound_url(url)
    req_headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "RepoGuard-Security-Scanner/1.0",
    }
    if headers:
        req_headers.update(headers)

    with client.stream("GET", url, headers=req_headers, follow_redirects=False) as resp:
        # Handle single allowlisted redirect if GitHub renames a repo
        if resp.status_code in (301, 302, 307, 308):
            location = resp.headers.get("Location", "")
            _assert_allowed_outbound_url(location)
            with client.stream("GET", location, headers=req_headers, follow_redirects=False) as redir:
                return _read_bounded_response(redir, max_bytes)
        return _read_bounded_response(resp, max_bytes)


def _read_bounded_response(resp: httpx.Response, max_bytes: int) -> tuple[int, dict[str, str], bytes]:
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        total += len(chunk)
        if total > max_bytes:
            # Keep up to max_bytes and stop reading
            excess = total - max_bytes
            chunks.append(chunk[: len(chunk) - excess] if excess < len(chunk) else b"")
            break
        chunks.append(chunk)
    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    return resp.status_code, resp_headers, b"".join(chunks)


def _format_api_error(status_code: int, headers: dict[str, str], context: str) -> str:
    if status_code == 404:
        return f"{context}: Repository or resource not found (HTTP 404). Private repositories require a token."
    if status_code in (403, 429):
        remaining = headers.get("x-ratelimit-remaining")
        reset = headers.get("x-ratelimit-reset")
        if remaining == "0" or status_code == 429:
            return (
                f"{context}: GitHub API rate limit exceeded (HTTP {status_code}). "
                f"Provide a GitHub Personal Access Token in Settings or Scan options."
                + (f" Reset epoch: {reset}." if reset else "")
            )
        return f"{context}: Access forbidden (HTTP {status_code})."
    if status_code == 401:
        return f"{context}: GitHub authentication failed (HTTP 401). Check your Personal Access Token."
    return f"{context}: GitHub API returned HTTP {status_code}."


def fetch_github_repository(
    repo_url: str,
    *,
    github_token: Optional[str] = None,
    max_files: int = MAX_FILES_TO_FETCH,
    client: Optional[httpx.Client] = None,
) -> IngestionResult:
    """Safely inspect a GitHub repository via REST API and raw.githubusercontent.com."""
    try:
        parsed = validate_github_repo_url(repo_url)
    except GitHubValidationError as exc:
        return IngestionResult(
            metadata=RepoMetadata(source_type="github", identity=repo_url.strip() or "invalid-url"),
            errors=[str(exc)],
            completeness=ScanCompleteness.FAILED,
            completeness_reasons=[str(exc)],
        )

    identity = f"{parsed.owner}/{parsed.repo}"
    metadata = RepoMetadata(
        source_type="github",
        identity=identity,
        url=parsed.canonical_url,
        owner=parsed.owner,
        name=parsed.repo,
    )

    api_headers: dict[str, str] = {"X-GitHub-Api-Version": "2022-11-28"}
    token = github_token.strip() if github_token else ""
    if token:
        api_headers["Authorization"] = f"Bearer {token}"

    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS)

    warnings: list[str] = []
    errors: list[str] = []
    completeness_reasons: list[str] = []
    skipped_files: list[dict] = []
    files: list[ScannedFile] = []
    partial = False

    try:
        # 1. Repository metadata
        repo_api = f"https://{ALLOWED_GITHUB_API_HOST}/repos/{quote(parsed.owner)}/{quote(parsed.repo)}"
        try:
            status, hdrs, body = _bounded_get(client, repo_api, headers=api_headers)
        except httpx.HTTPError as exc:
            msg = f"Network error contacting GitHub API: {exc}"
            return IngestionResult(
                metadata=metadata,
                errors=[msg],
                completeness=ScanCompleteness.FAILED,
                completeness_reasons=[msg],
            )

        if status != 200:
            err = _format_api_error(status, hdrs, "Repository lookup")
            return IngestionResult(
                metadata=metadata,
                errors=[err],
                completeness=ScanCompleteness.FAILED,
                completeness_reasons=[err],
            )

        import json

        repo_json: dict[str, Any] = json.loads(body.decode("utf-8", errors="replace"))
        metadata.description = repo_json.get("description")
        metadata.created_at = repo_json.get("created_at")
        metadata.updated_at = repo_json.get("updated_at")
        metadata.pushed_at = repo_json.get("pushed_at")
        metadata.default_branch = repo_json.get("default_branch") or "main"
        metadata.stars = repo_json.get("stargazers_count")
        metadata.forks = repo_json.get("forks_count")
        metadata.open_issues = repo_json.get("open_issues_count")
        metadata.watchers = repo_json.get("subscribers_count")
        metadata.archived = bool(repo_json.get("archived", False))
        metadata.is_fork = bool(repo_json.get("fork", False))
        lic = repo_json.get("license")
        if isinstance(lic, dict):
            metadata.license_name = lic.get("spdx_id") or lic.get("name")
        owner_obj = repo_json.get("owner")
        if isinstance(owner_obj, dict):
            metadata.owner_type = owner_obj.get("type")

        # 2. Owner account profile (best-effort)
        owner_api = f"https://{ALLOWED_GITHUB_API_HOST}/users/{quote(parsed.owner)}"
        try:
            st_u, hdr_u, body_u = _bounded_get(client, owner_api, headers=api_headers)
            if st_u == 200:
                u_json = json.loads(body_u.decode("utf-8", errors="replace"))
                metadata.owner_created_at = u_json.get("created_at")
                metadata.owner_followers = u_json.get("followers")
                metadata.owner_public_repos = u_json.get("public_repos")
            else:
                partial = True
                completeness_reasons.append(_format_api_error(st_u, hdr_u, "Owner metadata"))
        except (httpx.HTTPError, ValueError) as exc:
            partial = True
            completeness_reasons.append(f"Owner metadata unavailable: {exc}")

        # 3. Commit history
        commits_api = f"{repo_api}/commits?per_page=20"
        try:
            st_c, hdr_c, body_c = _bounded_get(client, commits_api, headers=api_headers)
            if st_c == 200:
                commits_json = json.loads(body_c.decode("utf-8", errors="replace"))
                if isinstance(commits_json, list):
                    for item in commits_json:
                        commit_inner = item.get("commit") or {}
                        author_inner = commit_inner.get("author") or {}
                        verif = commit_inner.get("verification") or {}
                        metadata.commits.append(
                            CommitSummary(
                                sha=str(item.get("sha", ""))[:12],
                                date=author_inner.get("date"),
                                author_name=author_inner.get("name"),
                                verified=verif.get("verified"),
                                verification_reason=verif.get("reason"),
                                message=str(commit_inner.get("message", "")).splitlines()[0]
                                if commit_inner.get("message")
                                else "",
                            )
                        )
                    # Inspect stats of earliest visible commit when history is small (<= 20)
                    if 0 < len(commits_json) < 20:
                        earliest_sha = commits_json[-1].get("sha")
                        if earliest_sha:
                            try:
                                st_d, _, body_d = _bounded_get(
                                    client,
                                    f"{repo_api}/commits/{quote(str(earliest_sha))}",
                                    headers=api_headers,
                                )
                                if st_d == 200:
                                    d_json = json.loads(body_d.decode("utf-8", errors="replace"))
                                    stats = d_json.get("stats") or {}
                                    c_files = d_json.get("files") or []
                                    metadata.commits[-1].files_changed = len(c_files)
                                    metadata.commits[-1].additions = stats.get("additions")
                                    metadata.commits[-1].deletions = stats.get("deletions")
                            except (httpx.HTTPError, ValueError):
                                pass
            else:
                partial = True
                completeness_reasons.append(_format_api_error(st_c, hdr_c, "Commit history"))
        except (httpx.HTTPError, ValueError) as exc:
            partial = True
            completeness_reasons.append(f"Commit history unavailable: {exc}")

        # 4. Contributors count
        contrib_api = f"{repo_api}/contributors?per_page=30&anon=1"
        try:
            st_ct, _, body_ct = _bounded_get(client, contrib_api, headers=api_headers)
            if st_ct == 200:
                ct_json = json.loads(body_ct.decode("utf-8", errors="replace"))
                if isinstance(ct_json, list):
                    metadata.contributors_count = len(ct_json)
        except (httpx.HTTPError, ValueError):
            pass

        # 5. Releases
        rel_api = f"{repo_api}/releases?per_page=10"
        try:
            st_r, _, body_r = _bounded_get(client, rel_api, headers=api_headers)
            if st_r == 200:
                r_json = json.loads(body_r.decode("utf-8", errors="replace"))
                if isinstance(r_json, list):
                    for r in r_json:
                        metadata.releases.append(
                            ReleaseSummary(
                                tag_name=str(r.get("tag_name", "")),
                                name=str(r.get("name") or ""),
                                published_at=r.get("published_at"),
                                prerelease=bool(r.get("prerelease", False)),
                                draft=bool(r.get("draft", False)),
                            )
                        )
        except (httpx.HTTPError, ValueError):
            pass

        # 6. Repository tree inventory
        branch = metadata.default_branch or "main"
        tree_api = f"{repo_api}/git/trees/{quote(branch, safe='')}?recursive=1"
        blob_entries: list[tuple[str, int]] = []
        try:
            st_t, hdr_t, body_t = _bounded_get(client, tree_api, headers=api_headers)
            if st_t != 200:
                err = _format_api_error(st_t, hdr_t, "File inventory lookup")
                errors.append(err)
                completeness_reasons.append(err)
                return IngestionResult(
                    metadata=metadata,
                    errors=errors,
                    warnings=warnings,
                    completeness=ScanCompleteness.FAILED,
                    completeness_reasons=list(dict.fromkeys(completeness_reasons)),
                )

            tree_json = json.loads(body_t.decode("utf-8", errors="replace"))
            if tree_json.get("truncated"):
                partial = True
                msg = "GitHub repository file tree was truncated by API size limits."
                warnings.append(msg)
                completeness_reasons.append(msg)

            for entry in tree_json.get("tree", []):
                if entry.get("type") != "blob":
                    continue
                raw_p = str(entry.get("path", ""))
                try:
                    clean_p = sanitize_relative_path(raw_p)
                except UnsafePathError:
                    skipped_files.append(
                        {"path": raw_p, "reason": "unsafe_path", "detail": "Skipped unsafe tree path."}
                    )
                    continue
                blob_entries.append((clean_p, int(entry.get("size") or 0)))
        except (httpx.HTTPError, ValueError) as exc:
            err = f"Failed to retrieve repository file tree: {exc}"
            errors.append(err)
            completeness_reasons.append(err)
            return IngestionResult(
                metadata=metadata,
                errors=errors,
                warnings=warnings,
                completeness=ScanCompleteness.FAILED,
                completeness_reasons=list(dict.fromkeys(completeness_reasons)),
            )

        metadata.total_files_discovered = len(blob_entries)

        # Prioritize most security-relevant files up to max_files
        prioritized = sorted(
            blob_entries,
            key=lambda item: (file_priority_score(item[0]), -item[1]),
            reverse=True,
        )

        selected = prioritized[:max_files]
        if len(prioritized) > max_files:
            partial = True
            msg = (
                f"Repository contains {len(prioritized)} files; "
                f"inspected top {max_files} security-relevant files."
            )
            warnings.append(msg)
            completeness_reasons.append(msg)
            for omitted_path, omitted_size in prioritized[max_files:]:
                skipped_files.append(
                    {
                        "path": omitted_path,
                        "reason": "fetch_cap_reached",
                        "detail": f"Not fetched due to {max_files}-file API fetch budget ({omitted_size} bytes).",
                    }
                )

        # 7. Fetch raw file contents safely (never send PAT to third-party hosts; raw.githubusercontent only)
        raw_headers = {"User-Agent": "RepoGuard-Security-Scanner/1.0"}
        if token:
            raw_headers["Authorization"] = f"Bearer {token}"

        failed_fetches = 0
        for rel_path, declared_size in selected:
            encoded_path = "/".join(quote(seg, safe="") for seg in rel_path.split("/"))
            raw_url = (
                f"https://{ALLOWED_GITHUB_RAW_HOST}/"
                f"{quote(parsed.owner)}/{quote(parsed.repo)}/{quote(branch, safe='')}/{encoded_path}"
            )
            try:
                st_f, _, raw_data = _bounded_get(
                    client,
                    raw_url,
                    headers=raw_headers,
                    max_bytes=MAX_RAW_FILE_BYTES + 1,
                )
            except httpx.HTTPError as exc:
                failed_fetches += 1
                skipped_files.append(
                    {"path": rel_path, "reason": "fetch_error", "detail": str(exc)}
                )
                continue

            if st_f != 200:
                failed_fetches += 1
                skipped_files.append(
                    {"path": rel_path, "reason": f"http_{st_f}", "detail": f"Raw fetch returned HTTP {st_f}."}
                )
                continue

            content, is_binary, truncated = decode_text_safely(raw_data, max_bytes=MAX_RAW_FILE_BYTES)
            if is_binary:
                skipped_files.append(
                    {
                        "path": rel_path,
                        "reason": "binary_file",
                        "detail": f"Binary file ({declared_size} bytes) not parsed as text.",
                    }
                )
            files.append(
                ScannedFile(
                    path=rel_path,
                    size_bytes=max(declared_size, len(raw_data)),
                    content=content,
                    is_binary=is_binary,
                    truncated=truncated or (declared_size > MAX_RAW_FILE_BYTES),
                    sha256=compute_sha256(raw_data[:MAX_RAW_FILE_BYTES]),
                )
            )

        if failed_fetches > 0:
            partial = True
            msg = f"{failed_fetches} selected file(s) could not be retrieved from raw.githubusercontent.com."
            warnings.append(msg)
            completeness_reasons.append(msg)

    finally:
        if own_client:
            client.close()

    if errors:
        completeness = ScanCompleteness.FAILED
    elif not files and metadata.total_files_discovered > 0:
        completeness = ScanCompleteness.FAILED
        errors.append("Repository files were discovered, but none could be retrieved.")
        completeness_reasons.append("Unable to retrieve repository file contents.")
    elif partial:
        completeness = ScanCompleteness.PARTIAL
    else:
        completeness = ScanCompleteness.COMPLETE

    return IngestionResult(
        metadata=metadata,
        files=files,
        skipped_files=skipped_files,
        warnings=warnings,
        errors=errors,
        completeness=completeness,
        completeness_reasons=list(dict.fromkeys(completeness_reasons)),
    )
