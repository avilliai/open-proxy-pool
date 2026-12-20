from dataclasses import dataclass
import asyncio
import ipaddress
import logging
import random
import re
import time
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

logger = logging.getLogger(__name__)

UA = "Mozilla/5.0 (compatible; OpenProxyPool/1.0; +https://github.com/avilliai/open-proxy-pool)"
HOST_PORT_RE = re.compile(r"(?:(https?|socks5h?|socks4)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})", re.I)


@dataclass(frozen=True)
class ProxySource:
    name: str
    url: str
    protocol: str  # "auto" | "http" | "socks5" | "socks4"
    tier: int = 1  # 1 = high-signal pre-checked, 2 = active aggregator, 3 = mega archive
    kind: str = "text"  # "text" | "proxycompass"
    max_lines: int = 0  # 0 = read 100% of every line with no cap
    params: tuple[tuple[str, str], ...] = ()


BUILTIN_SOURCES: list[ProxySource] = [
    # --- Tier 1: High-signal / frequently pre-checked sources (100% uncapped) ---
    ProxySource(
        name="proxifly/all",
        url="https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
        protocol="auto",
        tier=1,
    ),
    ProxySource(
        name="roosterkid/https",
        url="https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
        protocol="http",
        tier=1,
    ),
    ProxySource(
        name="roosterkid/socks5",
        url="https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
        protocol="socks5",
        tier=1,
    ),
    ProxySource(
        name="roosterkid/socks4",
        url="https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt",
        protocol="socks4",
        tier=1,
    ),
    ProxySource(
        name="monosans/socks5",
        url="https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        protocol="socks5",
        tier=1,
    ),
    ProxySource(
        name="monosans/socks4",
        url="https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
        protocol="socks4",
        tier=1,
    ),
    ProxySource(
        name="monosans/http",
        url="https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        protocol="http",
        tier=1,
    ),
    ProxySource(
        name="vakhov/https",
        url="https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt",
        protocol="http",
        tier=1,
    ),
    ProxySource(
        name="vakhov/socks5",
        url="https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt",
        protocol="socks5",
        tier=1,
    ),
    ProxySource(
        name="vakhov/socks4",
        url="https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks4.txt",
        protocol="socks4",
        tier=1,
    ),
    ProxySource(
        name="murong/socks5",
        url="https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5_checked.txt",
        protocol="socks5",
        tier=1,
    ),
    ProxySource(
        name="murong/socks4",
        url="https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks4_checked.txt",
        protocol="socks4",
        tier=1,
    ),
    ProxySource(
        name="murong/http",
        url="https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http_checked.txt",
        protocol="http",
        tier=1,
    ),
    ProxySource(
        name="zaeem/https",
        url="https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/https.txt",
        protocol="http",
        tier=1,
    ),
    ProxySource(
        name="zaeem/socks5",
        url="https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
        protocol="socks5",
        tier=1,
    ),
    ProxySource(
        name="proxyscrape/v4_all",
        url="https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text",
        protocol="auto",
        tier=1,
    ),
    ProxySource(
        name="proxycompass/socks5",
        url="https://proxycompass.com/api/v1/free-proxies/live",
        protocol="socks5",
        tier=1,
        kind="proxycompass",
        max_lines=2500,
        params=(("protocol", "SOCKS5"), ("page_size", "100")),
    ),
    ProxySource(
        name="proxycompass/socks4",
        url="https://proxycompass.com/api/v1/free-proxies/live",
        protocol="socks4",
        tier=1,
        kind="proxycompass",
        max_lines=2500,
        params=(("protocol", "SOCKS4"), ("page_size", "100")),
    ),
    ProxySource(
        name="proxycompass/http_elite",
        url="https://proxycompass.com/api/v1/free-proxies/live",
        protocol="http",
        tier=1,
        kind="proxycompass",
        max_lines=2000,
        params=(("protocol", "HTTP"), ("anonymity", "Elite"), ("page_size", "100")),
    ),
    # --- Tier 2: High-volume active public aggregators (100% uncapped) ---
    ProxySource(
        name="thespeedx/socks5",
        url="https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        protocol="socks5",
        tier=2,
    ),
    ProxySource(
        name="thespeedx/socks4",
        url="https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        protocol="socks4",
        tier=2,
    ),
    ProxySource(
        name="thespeedx/http",
        url="https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        protocol="http",
        tier=2,
    ),
    ProxySource(
        name="hookzof/socks5",
        url="https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
        protocol="socks5",
        tier=2,
    ),
    ProxySource(
        name="dpangestuw/socks5",
        url="https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks5_proxies.txt",
        protocol="socks5",
        tier=2,
    ),
    ProxySource(
        name="dpangestuw/socks4",
        url="https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/socks4_proxies.txt",
        protocol="socks4",
        tier=2,
    ),
    ProxySource(
        name="dpangestuw/http",
        url="https://raw.githubusercontent.com/dpangestuw/Free-Proxy/main/http_proxies.txt",
        protocol="http",
        tier=2,
    ),
    ProxySource(
        name="komutan/socks5",
        url="https://raw.githubusercontent.com/komutan234/Proxy-List-Free/main/proxies/socks5.txt",
        protocol="socks5",
        tier=2,
    ),
    ProxySource(
        name="ercin/https",
        url="https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/https.txt",
        protocol="http",
        tier=2,
    ),
    ProxySource(
        name="sunny9577/socks5",
        url="https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks5_proxies.txt",
        protocol="socks5",
        tier=2,
    ),
    ProxySource(
        name="sunny9577/http",
        url="https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt",
        protocol="http",
        tier=2,
    ),
    # --- Tier 3: Giant historical archive lists (550k+ lines each; reservoir-sampled at tail so active sources scan first) ---
    ProxySource(
        name="gfpcom/socks5",
        url="https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/socks5.txt",
        protocol="socks5",
        tier=3,
        max_lines=5000,
    ),
    ProxySource(
        name="gfpcom/https",
        url="https://raw.githubusercontent.com/wiki/gfpcom/free-proxy-list/lists/https.txt",
        protocol="http",
        tier=3,
        max_lines=5000,
    ),
]


def _is_public_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(ip.is_global and not ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_multicast and not ip.is_reserved)


def normalize_candidate(raw: str, default_protocol: str = "http") -> tuple[str, str, str, int] | None:
    """Parse a raw proxy line into (normalized_uri, protocol_group, host, port).

    Security: rejects loopback, RFC1918 private, and link-local IPs to prevent SSRF.
    Note: public free 'https://ip:port' entries are normalized to 'http://ip:port'
    because almost all public HTTPS proxies speak plain HTTP CONNECT tunneling.
    """
    line = (raw or "").strip()
    if not line or line.startswith("#"):
        return None

    def _map_scheme(proto: str) -> tuple[str, str]:
        p = proto.lower()
        if p in ("socks5", "socks5h"):
            return "socks5h", "socks5"
        if p == "socks4":
            return "socks4", "socks4"
        return "http", "http"

    if "://" in line:
        try:
            parsed = urlsplit(line)
            host = parsed.hostname or ""
            port = parsed.port
            if not host or port is None or not (1 <= port <= 65535) or not _is_public_ip(host):
                return None
            scheme, proto_group = _map_scheme(parsed.scheme)
            if parsed.username is not None:
                auth = f"{quote(parsed.username, safe='')}:{quote(parsed.password or '', safe='')}@"
            else:
                auth = ""
            return f"{scheme}://{auth}{host}:{port}", proto_group, host, port
        except ValueError:
            return None

    # Check host:port:user:pass
    parts = line.split(":", 3)
    if len(parts) == 4 and parts[1].isdigit():
        host, port_s, user, pwd = parts
        port = int(port_s)
        if _is_public_ip(host) and 1 <= port <= 65535:
            scheme, proto_group = _map_scheme("http" if default_protocol == "auto" else default_protocol)
            return f"{scheme}://{quote(user, safe='')}:{quote(pwd, safe='')}@{host}:{port}", proto_group, host, port

    match = HOST_PORT_RE.search(line)
    if not match:
        return None
    raw_scheme, host, port_s = match.groups()
    port = int(port_s)
    if not (1 <= port <= 65535) or not _is_public_ip(host):
        return None
    proto = raw_scheme or ("http" if default_protocol == "auto" else default_protocol)
    scheme, proto_group = _map_scheme(proto)
    return f"{scheme}://{host}:{port}", proto_group, host, port


@dataclass
class Candidate:
    url: str
    protocol: str
    host: str
    port: int
    source: str
    tier: int


async def _fetch_text_source(client: httpx.AsyncClient, src: ProxySource) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    # max_lines == 0 reads 100% of the source; capped sources (mega archives) sample bounded prefix
    read_limit = max(src.max_lines * 3, 15000) if src.max_lines > 0 else 0
    raw_lines: list[str] = []
    async with client.stream("GET", src.url, headers={"User-Agent": UA}) as resp:
        resp.raise_for_status()
        async for line in resp.aiter_lines():
            if line:
                raw_lines.append(line)
            if read_limit > 0 and len(raw_lines) >= read_limit:
                break

    if src.max_lines > 0 and len(raw_lines) > src.max_lines:
        random.shuffle(raw_lines)
        raw_lines = raw_lines[:src.max_lines]

    for line in raw_lines:
        norm = normalize_candidate(line, src.protocol)
        if not norm:
            continue
        url, proto, host, port = norm
        if url in seen:
            continue
        seen.add(url)
        out.append(Candidate(url=url, protocol=proto, host=host, port=port, source=src.name, tier=src.tier))
    return out


async def _fetch_proxycompass_source(client: httpx.AsyncClient, src: ProxySource) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    base_params = dict(src.params)
    max_pages = 25 if src.max_lines <= 0 else max(1, min(30, (src.max_lines + 99) // 100))
    for page in range(1, max_pages + 1):
        resp = await client.get(
            src.url,
            params={**base_params, "page": str(page)},
            headers={"User-Agent": UA, "Accept": "application/json"},
        )
        resp.raise_for_status()
        data = resp.json()
        rows = data.get("results") or []
        for row in rows:
            ip = row.get("ip_address")
            port = row.get("port")
            if not ip or not port:
                continue
            norm = normalize_candidate(f"{ip}:{port}", src.protocol)
            if not norm:
                continue
            url, proto, host, port_i = norm
            if url in seen:
                continue
            seen.add(url)
            out.append(Candidate(url=url, protocol=proto, host=host, port=port_i, source=src.name, tier=src.tier))
            if src.max_lines > 0 and len(out) >= src.max_lines:
                return out
        if not data.get("next"):
            break
    return out


async def fetch_all_sources(
    extra_sources: list[tuple[str, str]] | None = None,
    max_total: int = 0,
    exclude_urls: set[str] | None = None,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    sources = list(BUILTIN_SOURCES)
    for idx, (proto, url) in enumerate(extra_sources or [], 1):
        sources.append(ProxySource(name=f"custom/{idx}", url=url, protocol=proto, tier=1, max_lines=0))

    sem = asyncio.Semaphore(10)
    source_stats: list[dict[str, Any]] = []
    per_source: list[tuple[ProxySource, list[Candidate]]] = []

    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0), follow_redirects=True, trust_env=False) as client:
        async def _run(src: ProxySource):
            t0 = time.perf_counter()
            async with sem:
                try:
                    if src.kind == "proxycompass":
                        items = await asyncio.wait_for(_fetch_proxycompass_source(client, src), timeout=35.0)
                    else:
                        items = await asyncio.wait_for(_fetch_text_source(client, src), timeout=30.0)
                    ms = round((time.perf_counter() - t0) * 1000)
                    source_stats.append({
                        "name": src.name,
                        "tier": src.tier,
                        "protocol": src.protocol,
                        "ok": True,
                        "fetched": len(items),
                        "latency_ms": ms,
                        "error": "",
                    })
                    per_source.append((src, items))
                except Exception as exc:
                    ms = round((time.perf_counter() - t0) * 1000)
                    logger.warning("source %s fetch failed: %s", src.name, exc)
                    source_stats.append({
                        "name": src.name,
                        "tier": src.tier,
                        "protocol": src.protocol,
                        "ok": False,
                        "fetched": 0,
                        "latency_ms": ms,
                        "error": str(exc)[:180],
                    })

        await asyncio.gather(*(_run(s) for s in sources))

    # Interleave Tier 1 (2x) + Tier 2 (1x) first so all active fresh sources scan cleanly,
    # then append Tier 3 mega archive samples. max_total == 0 keeps 100% of unique candidates.
    excluded = exclude_urls or set()
    global_seen: set[str] = set()
    ordered: list[Candidate] = []
    cap = max_total if max_total > 0 else 10**9

    tier1_iters, tier2_iters, tier3_iters = [], [], []
    for src, items in per_source:
        if not items:
            continue
        shuffled = list(items)
        random.shuffle(shuffled)
        if src.tier == 1:
            tier1_iters.append(iter(shuffled))
        elif src.tier == 2:
            tier2_iters.append(iter(shuffled))
        else:
            tier3_iters.append(iter(shuffled))
    random.shuffle(tier1_iters)
    random.shuffle(tier2_iters)
    random.shuffle(tier3_iters)

    def _pull_one(it) -> Candidate | None:
        while True:
            cand = next(it, None)
            if cand is None:
                return None
            if cand.url not in excluded and cand.url not in global_seen:
                global_seen.add(cand.url)
                return cand

    while (tier1_iters or tier2_iters) and len(ordered) < cap:
        next_t1 = []
        for it in tier1_iters:
            alive_it = True
            for _ in range(2):
                if len(ordered) >= cap:
                    break
                c = _pull_one(it)
                if c is None:
                    alive_it = False
                    break
                ordered.append(c)
            if alive_it:
                next_t1.append(it)
        tier1_iters = next_t1

        next_t2 = []
        for it in tier2_iters:
            if len(ordered) >= cap:
                break
            c = _pull_one(it)
            if c is not None:
                ordered.append(c)
                next_t2.append(it)
        tier2_iters = next_t2

    while tier3_iters and len(ordered) < cap:
        next_t3 = []
        for it in tier3_iters:
            if len(ordered) >= cap:
                break
            c = _pull_one(it)
            if c is not None:
                ordered.append(c)
                next_t3.append(it)
        tier3_iters = next_t3

    source_stats.sort(key=lambda x: (x["tier"], x["name"]))
    return ordered[:cap] if max_total > 0 else ordered, source_stats
