import httpx

from engine.deps.osv_check import check_requirements_text, parse_requirements

DETAIL = {
    "GHSA-aaaa": {
        "id": "GHSA-aaaa", "aliases": ["PYSEC-1"], "summary": "RCE in yaml",
        "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"name": "pyyaml"},
                      "ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}],
    },
    "PYSEC-1": {"id": "PYSEC-1", "aliases": ["GHSA-aaaa"], "summary": "dup"},
}


def make_client(batch_results, fail_detail=False):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("querybatch"):
            return httpx.Response(200, json={"results": batch_results})
        vid = request.url.path.rsplit("/", 1)[1]
        if fail_detail:
            return httpx.Response(500)
        return httpx.Response(200, json=DETAIL[vid])
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_parse_pinned_and_unpinned():
    pkgs, unpinned = parse_requirements("flask==2.0.0\nrequests>=2\n# c\n-r x.txt\npyyaml[x]==5.3 # old\n")
    assert [(p["name"], p["version"], p["line"]) for p in pkgs] == [("flask", "2.0.0", 1), ("pyyaml", "5.3", 5)]
    assert unpinned == 1


def test_vulnerable_package_becomes_finding_and_aliases_are_merged():
    client = make_client([{"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-1"}]}, {}])
    findings, warnings = check_requirements_text("pyyaml==5.3\nflask==3.0.0\n", "requirements.txt", client)
    assert len(findings) == 1 and not warnings
    f = findings[0]
    assert f.severity.value == "critical" and f.confidence.value == "confirmed"
    assert f.file == "requirements.txt" and f.line_start == 1 and f.detection_method == "osv"
    assert "fixed in 5.4" in f.message


def test_clean_packages_give_no_findings():
    findings, _ = check_requirements_text("flask==3.0.0\n", "requirements.txt", make_client([{}]))
    assert findings == []


def test_detail_failure_still_reports_with_default_severity():
    client = make_client([{"vulns": [{"id": "GHSA-aaaa"}]}], fail_detail=True)
    findings, _ = check_requirements_text("pyyaml==5.3\n", "requirements.txt", client)
    assert len(findings) == 1 and findings[0].severity.value == "medium"


def test_network_error_is_a_warning_not_a_crash():
    def boom(request):
        raise httpx.ConnectError("no network")
    client = httpx.Client(transport=httpx.MockTransport(boom))
    findings, warnings = check_requirements_text("pyyaml==5.3\n", "requirements.txt", client)
    assert findings == [] and "skipped" in warnings[0]