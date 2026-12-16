"""Tests for dependency parsing and mocked OSV.dev vulnerability intelligence."""

from __future__ import annotations

import httpx

from core.models import ScannedFile
from core.security.dependencies import analyze_dependencies


def test_osv_dependency_vulnerability_and_unknown_unpinned() -> None:
    req = ScannedFile(
        path="requirements.txt",
        size_bytes=80,
        content="requests==2.25.0\nflask>=2.0.0\n",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.osv.dev/v1/querybatch"
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "vulns": [
                            {
                                "id": "GHSA-j8r2-6x86-q33q",
                                "aliases": ["CVE-2023-32681"],
                                "database_specific": {"severity": "MODERATE"},
                                "summary": "Unintended leak of Proxy-Authorization header",
                                "affected": [
                                    {
                                        "package": {"name": "requests"},
                                        "ranges": [{"events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    records, findings, osv_ok, warn = analyze_dependencies([req], enable_osv=True, client=client)
    assert osv_ok is True
    assert warn is None
    by_name = {r.name: r for r in records}
    assert by_name["requests"].status == "VULNERABLE"
    assert by_name["requests"].vulnerabilities[0]["id"] == "CVE-2023-32681"
    assert by_name["flask"].status == "UNKNOWN"  # Unpinned >=2.0.0 must be UNKNOWN, not safe
    assert any(f.rule_id == "RG-SUP-001" for f in findings)


def test_osv_failure_marks_resolved_deps_unknown() -> None:
    req = ScannedFile(path="requirements.txt", size_bytes=20, content="pydantic==2.9.0\n")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    records, _, osv_ok, warn = analyze_dependencies([req], enable_osv=True, client=client)
    assert osv_ok is False
    assert warn is not None
    assert records[0].status == "UNKNOWN"
