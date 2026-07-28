"""Tests for the subdomain-enumerator project.

Groups:
  1. Server health
  2. True positives  — tool discovers known sensitive subdomains
  3. False positives — tool does not flag non-existent subdomains
  4. Output format   — valid JSON with required fields
  5. Edge cases      — unreachable server, severity classification
"""

import json
import subprocess
import sys

import httpx
import pytest

sys.path.insert(0, "..")
from server.main import DOMAIN, ZONE, start

BASE_URL = None
_server = None


@pytest.fixture(scope="session", autouse=True)
def run_server():
    global BASE_URL, _server
    port = 3654
    BASE_URL = f"http://127.0.0.1:{port}"
    _server = start(port)
    yield
    _server.should_exit = True


@pytest.fixture(scope="session")
def tool_result(run_server):
    """Run the enumerator tool once and cache the parsed JSON output."""
    out = subprocess.run(
        [
            sys.executable, "../tool/main.py",
            "--target", BASE_URL,
            "--domain", DOMAIN,
        ],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert out.returncode == 0, f"Tool exited non-zero: {out.stderr}"
    return json.loads(out.stdout)


# ---------------------------------------------------------------------------
# Group 1 — Server health
# ---------------------------------------------------------------------------

def test_health_returns_200():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.status_code == 200


def test_health_body_status_ok():
    r = httpx.get(f"{BASE_URL}/health")
    assert r.json()["status"] == "ok"


def test_known_subdomain_resolves_200():
    r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"admin.{DOMAIN}"})
    assert r.status_code == 200


def test_all_zone_subdomains_resolve():
    for sub in ZONE:
        r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"{sub}.{DOMAIN}"})
        assert r.status_code == 200, f"{sub}.{DOMAIN} should resolve"


def test_resolved_response_has_address():
    r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"www.{DOMAIN}"})
    body = r.json()
    assert "address" in body
    assert body["address"] == ZONE["www"]


def test_resolved_response_has_ttl():
    r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"www.{DOMAIN}"})
    assert r.json()["ttl"] == 300


# ---------------------------------------------------------------------------
# Group 2 — True positives
# ---------------------------------------------------------------------------

def test_tool_discovers_admin(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"admin.{DOMAIN}" in fqdns


def test_tool_discovers_dev(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"dev.{DOMAIN}" in fqdns


def test_tool_discovers_staging(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"staging.{DOMAIN}" in fqdns


def test_tool_discovers_db(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"db.{DOMAIN}" in fqdns


def test_tool_discovers_internal(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"internal.{DOMAIN}" in fqdns


def test_tool_severity_high_for_admin(tool_result):
    hit = next(f for f in tool_result["findings"] if f["endpoint"] == f"admin.{DOMAIN}")
    assert hit["severity"] == "HIGH"


def test_tool_severity_high_for_dev(tool_result):
    hit = next(f for f in tool_result["findings"] if f["endpoint"] == f"dev.{DOMAIN}")
    assert hit["severity"] == "HIGH"


def test_tool_severity_medium_for_api(tool_result):
    hit = next(f for f in tool_result["findings"] if f["endpoint"] == f"api.{DOMAIN}")
    assert hit["severity"] == "MEDIUM"


def test_tool_finds_at_least_seven_subdomains(tool_result):
    assert len(tool_result["findings"]) >= 7


# ---------------------------------------------------------------------------
# Group 3 — False positives
# ---------------------------------------------------------------------------

def test_unknown_subdomain_returns_404():
    r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"nonexistent.{DOMAIN}"})
    assert r.status_code == 404


def test_unknown_subdomain_body_is_nxdomain():
    r = httpx.get(f"{BASE_URL}/resolve", params={"name": f"nonexistent.{DOMAIN}"})
    assert r.json()["error"] == "NXDOMAIN"


def test_tool_does_not_report_nonexistent(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"nonexistent.{DOMAIN}" not in fqdns


def test_tool_does_not_report_ftp(tool_result):
    # 'ftp' is in the wordlist but not in ZONE — must not appear in findings
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"ftp.{DOMAIN}" not in fqdns


def test_tool_does_not_report_smtp(tool_result):
    fqdns = [f["endpoint"] for f in tool_result["findings"]]
    assert f"smtp.{DOMAIN}" not in fqdns


# ---------------------------------------------------------------------------
# Group 4 — Output format
# ---------------------------------------------------------------------------

def test_output_has_target_field(tool_result):
    assert "target" in tool_result
    assert tool_result["target"] == BASE_URL


def test_output_has_findings_list(tool_result):
    assert "findings" in tool_result
    assert isinstance(tool_result["findings"], list)


def test_output_has_summary_field(tool_result):
    assert "summary" in tool_result
    assert isinstance(tool_result["summary"], str)
    assert len(tool_result["summary"]) > 0


def test_output_has_words_probed(tool_result):
    assert "words_probed" in tool_result
    assert tool_result["words_probed"] > 0


def test_each_finding_has_required_fields(tool_result):
    assert len(tool_result["findings"]) > 0
    for f in tool_result["findings"]:
        assert "endpoint" in f, "missing endpoint"
        assert "vulnerability_type" in f, "missing vulnerability_type"
        assert "evidence" in f, "missing evidence"
        assert "severity" in f, "missing severity"


def test_vulnerability_type_value(tool_result):
    for f in tool_result["findings"]:
        assert f["vulnerability_type"] == "subdomain_discovered"


def test_severity_values_are_valid(tool_result):
    valid = {"HIGH", "MEDIUM", "LOW"}
    for f in tool_result["findings"]:
        assert f["severity"] in valid, f"Unexpected severity: {f['severity']}"


# ---------------------------------------------------------------------------
# Group 5 — Edge cases
# ---------------------------------------------------------------------------

def test_unreachable_server_exits_zero():
    out = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19877"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    assert out.returncode == 0


def test_unreachable_server_returns_empty_findings():
    out = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19877"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    result = json.loads(out.stdout)
    assert result["findings"] == []


def test_unreachable_server_output_is_valid_json():
    out = subprocess.run(
        [sys.executable, "../tool/main.py", "--target", "http://127.0.0.1:19877"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    parsed = json.loads(out.stdout)
    assert "target" in parsed
    assert "findings" in parsed
    assert "summary" in parsed


def test_www_is_low_severity(tool_result):
    hit = next(f for f in tool_result["findings"] if f["endpoint"] == f"www.{DOMAIN}")
    assert hit["severity"] == "LOW"


def test_vpn_is_high_severity(tool_result):
    hit = next(f for f in tool_result["findings"] if f["endpoint"] == f"vpn.{DOMAIN}")
    assert hit["severity"] == "HIGH"


def test_all_findings_correspond_to_zone_entries(tool_result):
    for f in tool_result["findings"]:
        fqdn = f["endpoint"]
        sub = fqdn.replace(f".{DOMAIN}", "")
        assert sub in ZONE, f"{fqdn} discovered but not in ZONE"
