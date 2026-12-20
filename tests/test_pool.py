import httpx
import pytest

from app.api import create_app
from app.checker import CheckResult
from app.config import Settings, parse_extra_sources, parse_target_probes
from app.pool import DynamicProxyPool, compute_score
from app.sources import Candidate, normalize_candidate


def test_normalize_candidate_filters_private_ips_and_maps_schemes():
    assert normalize_candidate("1.1.1.1:1080", "socks5") == ("socks5h://1.1.1.1:1080", "socks5", "1.1.1.1", 1080)
    assert normalize_candidate("https://8.8.8.8:8080", "auto") == ("http://8.8.8.8:8080", "http", "8.8.8.8", 8080)
    assert normalize_candidate("socks4://9.9.9.9:4145", "auto") == ("socks4://9.9.9.9:4145", "socks4", "9.9.9.9", 4145)
    # SSRF guard: reject loopback & RFC1918 private networks
    assert normalize_candidate("127.0.0.1:8080", "http") is None
    assert normalize_candidate("10.0.0.1:8080", "http") is None
    assert normalize_candidate("192.168.1.1:8080", "http") is None
    assert normalize_candidate("169.254.169.254:80", "http") is None
    assert normalize_candidate("# comment", "http") is None


def test_parse_config_helpers():
    assert parse_target_probes("a=https://a.example/ok, b=http://b.example/x, bad") == {
        "a": "https://a.example/ok",
        "b": "http://b.example/x",
    }
    assert parse_extra_sources("socks5|https://x.example/s5.txt,https://y.example/all.txt") == [
        ("socks5", "https://x.example/s5.txt"),
        ("auto", "https://y.example/all.txt"),
    ]


@pytest.mark.asyncio
async def test_pool_harvest_query_next_and_feedback_eviction(tmp_path, monkeypatch):
    cfg = Settings(
        data_file=tmp_path / "verified.json",
        target_pool_size=10,
        min_alive_proxies=2,
        max_consecutive_fails=2,
        target_probes={"demo": "https://demo.example/check"},
    )
    pool = DynamicProxyPool(cfg)

    cands = [
        Candidate("socks5h://203.0.113.1:1080", "socks5", "203.0.113.1", 1080, "s1", 1),
        Candidate("http://203.0.113.2:8080", "http", "203.0.113.2", 8080, "s2", 1),
        Candidate("socks5h://203.0.113.3:1080", "socks5", "203.0.113.3", 1080, "s1", 1),
    ]

    async def fake_fetch(**kwargs):
        return cands, [{"name": "s1", "tier": 1, "protocol": "socks5", "ok": True, "fetched": 2, "latency_ms": 50, "error": ""}]

    async def fake_tcp(items, **kwargs):
        return list(items)

    async def fake_verify(items, **kwargs):
        return [
            CheckResult(cands[0].url, "socks5", "203.0.113.1", 1080, "s1", 1, True, 450, "203.0.113.1", {"demo": {"ok": True, "latency_ms": 480}}),
            CheckResult(cands[1].url, "http", "203.0.113.2", 8080, "s2", 1, True, 1800, "203.0.113.2", {"demo": {"ok": False, "status": 403, "latency_ms": 900}}),
            CheckResult(cands[2].url, "socks5", "203.0.113.3", 1080, "s1", 1, False, 5000, error="timeout"),
        ]

    monkeypatch.setattr("app.pool.fetch_all_sources", fake_fetch)
    monkeypatch.setattr("app.pool.tcp_prefilter", fake_tcp)
    monkeypatch.setattr(pool.checker, "verify_batch", fake_verify)

    summary = await pool.harvest_once()
    assert summary["newly_added"] == 2
    assert summary["total_alive"] == 2
    assert len(pool.query(target="demo")) == 1
    assert pool.query(target="demo")[0]["url"] == "socks5h://203.0.113.1:1080"
    assert len(pool.query(max_latency=1000)) == 1

    # Round-robin next_proxy and exclusion
    p1 = await pool.next_proxy()
    p2 = await pool.next_proxy(exclude={p1["url"]})
    assert p1["url"] != p2["url"]

    # Feedback eviction after 2 consecutive failures
    r1 = await pool.record_feedback("http://203.0.113.2:8080", ok=False, reason="reset")
    assert r1["evicted"] is False
    r2 = await pool.record_feedback("http://203.0.113.2:8080", ok=False, reason="reset")
    assert r2["evicted"] is True
    assert len(pool.proxies) == 1

    # Persisted reload works cleanly
    pool2 = DynamicProxyPool(cfg)
    await pool2.load()
    assert len(pool2.proxies) == 2  # snapshot from harvest before feedback


@pytest.mark.asyncio
async def test_api_endpoints_and_txt_subscription(tmp_path):
    cfg = Settings(data_file=tmp_path / "verified.json", api_key="", admin_key="")
    app = create_app(cfg, start_background=False)
    pool = DynamicProxyPool(cfg)
    pool.proxies["socks5h://203.0.113.10:1080"] = {
        "url": "socks5h://203.0.113.10:1080",
        "protocol": "socks5",
        "host": "203.0.113.10",
        "port": 1080,
        "source": "test",
        "tier": 1,
        "exit_ip": "203.0.113.10",
        "latency_ms": 500,
        "ok_count": 3,
        "fail_count": 0,
        "consecutive_fails": 0,
        "score": compute_score({"ok_count": 3, "fail_count": 0, "consecutive_fails": 0, "latency_ms": 500}),
        "targets": {"justsimple": {"ok": True, "latency_ms": 600}},
    }
    app.state.pool = pool

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/")).status_code == 200
        rh = await client.get("/health")
        assert rh.status_code == 200 and rh.json()["alive"] == 1

        rt = await client.get("/proxies.txt?protocol=socks5&target=justsimple")
        assert rt.status_code == 200 and rt.text.strip() == "socks5h://203.0.113.10:1080"

        rn = await client.get("/api/v1/proxy/next?target=justsimple")
        assert rn.status_code == 200 and rn.json()["url"] == "socks5h://203.0.113.10:1080"

        rf = await client.post("/api/v1/feedback", json={"proxy": "socks5h://203.0.113.10:1080", "ok": True, "latency_ms": 420})
        assert rf.status_code == 200 and rf.json()["found"] is True

        # Multi-protocol comma-separated query support
        pool.proxies["socks4://203.0.113.11:4145"] = {
            "url": "socks4://203.0.113.11:4145",
            "protocol": "socks4",
            "host": "203.0.113.11",
            "port": 4145,
            "source": "test",
            "tier": 1,
            "exit_ip": "203.0.113.11",
            "latency_ms": 400,
            "ok_count": 2,
            "fail_count": 0,
            "consecutive_fails": 0,
            "score": 85.0,
            "targets": {},
        }
        rm = await client.get("/proxies.txt?protocol=http,socks5")
        assert rm.status_code == 200
        lines = [ln for ln in rm.text.splitlines() if ln.strip()]
        assert lines == ["socks5h://203.0.113.10:1080"]


@pytest.mark.asyncio
async def test_unlimited_wave_harvest_streams_live(tmp_path, monkeypatch):
    cfg = Settings(
        data_file=tmp_path / "verified.json",
        target_pool_size=0,
        max_pool_size=500,
        harvest_wave_size=200,
        max_candidates_per_cycle=500,
    )
    pool = DynamicProxyPool(cfg)
    cands = [
        Candidate(f"socks4://1.2.3.{i}:1080", "socks4", f"1.2.3.{i}", 1080, "s4", 2)
        for i in range(1, 6)
    ]

    async def fake_fetch(**kwargs):
        return cands, [{"name": "s4", "tier": 2, "protocol": "socks4", "ok": True, "fetched": 5, "latency_ms": 20, "error": ""}]

    async def fake_tcp(items, **kwargs):
        return list(items[:4])

    async def fake_verify(items, on_result=None, **kwargs):
        out = []
        for idx, c in enumerate(items):
            res = CheckResult(c.url, c.protocol, c.host, c.port, c.source, c.tier, idx < 3, 500 + idx * 50, c.host)
            out.append(res)
            if on_result is not None:
                await on_result(res)
        return out

    monkeypatch.setattr("app.pool.fetch_all_sources", fake_fetch)
    monkeypatch.setattr("app.pool.tcp_prefilter", fake_tcp)
    monkeypatch.setattr(pool.checker, "verify_batch", fake_verify)

    summary = await pool.harvest_once()
    assert summary["total_alive"] == 3
    assert summary["newly_added"] == 3
    assert summary["tcp_passed"] == 4
    # TCP-failed candidate (5th) and HTTP-failed candidate (4th) both enter dead_until cache
    assert len(pool.dead_until) == 2
    assert pool.stats()["by_protocol"] == {"socks4": 3}
