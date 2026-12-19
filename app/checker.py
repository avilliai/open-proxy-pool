import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import re
import time
from typing import Iterable

import httpx

from app.sources import Candidate

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/136 Safari/537.36"

# Neutral, fast, general-purpose HTTPS endpoints returning the caller's exit IP
GENERAL_CHECK_URLS = (
    ("cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("ipify", "https://api.ipify.org?format=json"),
    ("httpbin", "https://httpbin.org/ip"),
)

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


@dataclass
class CheckResult:
    url: str
    protocol: str
    host: str
    port: int
    source: str
    tier: int
    ok: bool
    latency_ms: int
    exit_ip: str = ""
    targets: dict[str, dict] = field(default_factory=dict)
    error: str = ""


async def tcp_prefilter(
    candidates: Iterable[Candidate],
    timeout: float = 1.5,
    concurrency: int = 200,
) -> list[Candidate]:
    """Stage 1: ultra-fast async TCP connect check to reject dead IPs before HTTPS probing."""
    sem = asyncio.Semaphore(max(10, concurrency))
    passed: list[Candidate] = []

    async def _probe(cand: Candidate) -> None:
        async with sem:
            writer = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(cand.host, cand.port),
                    timeout=timeout,
                )
                passed.append(cand)
            except Exception:
                return
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

    await asyncio.gather(*(_probe(c) for c in candidates))
    return passed


def _extract_exit_ip(kind: str, text: str) -> str:
    if kind == "cloudflare":
        for line in text.splitlines():
            if line.startswith("ip="):
                return line.split("=", 1)[1].strip()
    match = IP_RE.search(text or "")
    return match.group(1) if match else ""


def _bounded_get(
    client: httpx.Client,
    url: str,
    headers: dict[str, str],
    deadline: float,
    max_bytes: int = 4096,
) -> tuple[int, str]:
    """Perform a GET request with a strict wall-clock deadline and body size cap
    so tarpit / slow-trickle free proxies cannot tie up worker threads.
    """
    with client.stream("GET", url, headers=headers) as resp:
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_bytes(chunk_size=1024):
            if chunk:
                chunks.append(chunk)
                total += len(chunk)
            if total >= max_bytes or time.perf_counter() > deadline:
                break
        if time.perf_counter() > deadline and total == 0:
            raise httpx.ReadTimeout("wall-clock deadline exceeded")
        text = b"".join(chunks).decode("utf-8", errors="replace")
        return resp.status_code, text


def _sync_verify_one(
    cand: Candidate,
    http_timeout: float,
    target_probes: dict[str, str],
    check_index: int = 0,
) -> CheckResult:
    """Stage 2: synchronous httpx.Client proxy check executed in a bounded thread pool.
    Using sync sockets inside a thread pool avoids asyncio/socksio teardown hangs on dead
    SOCKS5 proxies while keeping FastAPI's event loop completely non-blocking.
    """
    t0 = time.perf_counter()
    timeout = httpx.Timeout(
        read=http_timeout,
        connect=min(3.0, http_timeout),
        write=min(3.0, http_timeout),
        pool=3.0,
    )
    try:
        with httpx.Client(
            proxy=cand.url,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            # Try rotated general HTTPS endpoints; only fall back to a second endpoint
            # if the first endpoint itself rate-limits or returns a 5xx server error.
            exit_ip = ""
            general_ok = False
            last_err = ""
            for offset in range(2):
                kind, check_url = GENERAL_CHECK_URLS[(check_index + offset) % len(GENERAL_CHECK_URLS)]
                try:
                    status, text = _bounded_get(
                        client,
                        check_url,
                        {"User-Agent": UA},
                        deadline=time.perf_counter() + http_timeout + 1.5,
                    )
                    if status == 200:
                        exit_ip = _extract_exit_ip(kind, text)
                        if exit_ip:
                            general_ok = True
                            break
                        last_err = f"{kind} returned unexpected body"
                        break
                    last_err = f"{kind} HTTP {status}"
                    if status not in (429, 500, 502, 503, 504):
                        break
                except Exception as exc:
                    last_err = f"{kind}: {type(exc).__name__}"
                    break

            base_ms = round((time.perf_counter() - t0) * 1000)
            if not general_ok:
                return CheckResult(
                    url=cand.url,
                    protocol=cand.protocol,
                    host=cand.host,
                    port=cand.port,
                    source=cand.source,
                    tier=cand.tier,
                    ok=False,
                    latency_ms=base_ms,
                    error=last_err or "general HTTPS check failed",
                )

            # Optional target-specific probes (isolated client avoids stale proxy tunnel reuse issues)
            target_results: dict[str, dict] = {}
            for name, target_url in (target_probes or {}).items():
                tt0 = time.perf_counter()
                try:
                    with httpx.Client(
                        proxy=cand.url,
                        timeout=timeout,
                        follow_redirects=True,
                        trust_env=False,
                    ) as target_client:
                        t_status, _ = _bounded_get(
                            target_client,
                            target_url,
                            {"User-Agent": UA},
                            deadline=time.perf_counter() + http_timeout + 1.5,
                        )
                    tms = round((time.perf_counter() - tt0) * 1000)
                    target_results[name] = {
                        "ok": 200 <= t_status < 400,
                        "status": t_status,
                        "latency_ms": tms,
                    }
                except Exception as exc:
                    target_results[name] = {
                        "ok": False,
                        "status": 0,
                        "latency_ms": round((time.perf_counter() - tt0) * 1000),
                        "error": f"{type(exc).__name__}: {str(exc)[:80]}",
                    }

            return CheckResult(
                url=cand.url,
                protocol=cand.protocol,
                host=cand.host,
                port=cand.port,
                source=cand.source,
                tier=cand.tier,
                ok=True,
                latency_ms=base_ms,
                exit_ip=exit_ip,
                targets=target_results,
            )
    except Exception as exc:
        return CheckResult(
            url=cand.url,
            protocol=cand.protocol,
            host=cand.host,
            port=cand.port,
            source=cand.source,
            tier=cand.tier,
            ok=False,
            latency_ms=round((time.perf_counter() - t0) * 1000),
            error=f"{type(exc).__name__}: {str(exc)[:100]}",
        )


class ProxyChecker:
    def __init__(self, concurrency: int = 32):
        self._executor = ThreadPoolExecutor(max_workers=max(4, concurrency), thread_name_prefix="proxy-chk")
        self._counter = 0

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    async def verify_batch(
        self,
        candidates: list[Candidate],
        http_timeout: float = 6.0,
        target_probes: dict[str, str] | None = None,
        concurrency: int = 32,
        stop_after_ok: int | None = None,
    ) -> list[CheckResult]:
        if not candidates:
            return []
        loop = asyncio.get_running_loop()
        sem = asyncio.Semaphore(max(4, concurrency))
        results: list[CheckResult] = []
        ok_count = 0
        stop_event = asyncio.Event()

        hard_task_timeout = max(8.0, http_timeout * (2.5 + len(target_probes or {})) + 4.0)

        async def _one(cand: Candidate) -> None:
            nonlocal ok_count
            if stop_event.is_set():
                return
            async with sem:
                if stop_event.is_set():
                    return
                idx = self._counter
                self._counter += 1
                try:
                    res = await asyncio.wait_for(
                        loop.run_in_executor(
                            self._executor,
                            _sync_verify_one,
                            cand,
                            http_timeout,
                            target_probes or {},
                            idx,
                        ),
                        timeout=hard_task_timeout,
                    )
                except asyncio.TimeoutError:
                    res = CheckResult(
                        url=cand.url,
                        protocol=cand.protocol,
                        host=cand.host,
                        port=cand.port,
                        source=cand.source,
                        tier=cand.tier,
                        ok=False,
                        latency_ms=round(hard_task_timeout * 1000),
                        error="hard task timeout",
                    )
                results.append(res)
                if res.ok:
                    ok_count += 1
                    if stop_after_ok is not None and ok_count >= stop_after_ok:
                        stop_event.set()

        await asyncio.gather(*(_one(c) for c in candidates))
        return results
