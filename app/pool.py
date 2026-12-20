import asyncio
import json
import logging
import time
from typing import Any

from app.checker import CheckResult, ProxyChecker, tcp_prefilter
from app.config import Settings
from app.sources import Candidate, fetch_all_sources

logger = logging.getLogger(__name__)


def compute_score(entry: dict[str, Any]) -> float:
    ok = int(entry.get("ok_count", 0))
    fail = int(entry.get("fail_count", 0))
    consec_fail = int(entry.get("consecutive_fails", 0))
    latency = float(entry.get("latency_ms") or 5000.0)

    # Smoothed success rate (Laplace prior favoring proven nodes)
    rate = (ok + 1.0) / (ok + fail + 2.0)
    rate_score = rate * 60.0

    # Latency score: <= 400ms -> 35 pts, 6000ms -> ~5 pts
    if latency <= 400:
        lat_score = 35.0
    elif latency >= 8000:
        lat_score = 0.0
    else:
        lat_score = max(0.0, 35.0 * (1.0 - (latency - 400.0) / 7600.0))

    # Streak bonus (up to +5) and failure penalty
    streak_bonus = min(5.0, ok * 1.0)
    penalty = consec_fail * 20.0
    return round(max(0.0, min(100.0, rate_score + lat_score + streak_bonus - penalty)), 1)


class DynamicProxyPool:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.from_env()
        self.checker = ProxyChecker(concurrency=self.settings.check_concurrency)
        self.proxies: dict[str, dict[str, Any]] = {}
        self.dead_until: dict[str, float] = {}
        self.source_stats: list[dict[str, Any]] = []
        self.rr_cursor: int = 0
        self.lock = asyncio.Lock()
        self.harvest_lock = asyncio.Lock()
        self.recheck_lock = asyncio.Lock()
        self.harvesting: bool = False
        self.rechecking: bool = False
        self.last_harvest_at: float = 0.0
        self.last_harvest_duration_ms: int = 0
        self.last_harvest_summary: dict[str, Any] = {}
        self.harvest_progress: dict[str, Any] = {}
        self.last_recheck_at: float = 0.0
        self._wake_harvest = asyncio.Event()

    async def load(self) -> None:
        path = self.settings.data_file
        if not path.is_file():
            return
        try:
            raw = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, list):
            return
        async with self.lock:
            for item in raw:
                if isinstance(item, dict) and item.get("url"):
                    item["score"] = compute_score(item)
                    self.proxies[item["url"]] = item
        logger.info("loaded %d cached verified proxies from %s", len(self.proxies), path)

    async def save(self) -> None:
        path = self.settings.data_file
        async with self.lock:
            snapshot = sorted(self.proxies.values(), key=lambda x: (-x.get("score", 0), x.get("latency_ms", 99999)))
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", "utf-8")
        temp.replace(path)

    def _prune_dead_cache(self, now: float) -> None:
        expired = [u for u, until in self.dead_until.items() if until <= now]
        for u in expired:
            self.dead_until.pop(u, None)

    def _apply_check_result(self, res: CheckResult, now: float) -> None:
        if res.ok:
            prev = self.proxies.get(res.url)
            if prev:
                ema_lat = round(prev.get("latency_ms", res.latency_ms) * 0.6 + res.latency_ms * 0.4)
                prev["latency_ms"] = ema_lat
                prev["ok_count"] = int(prev.get("ok_count", 0)) + 1
                prev["consecutive_fails"] = 0
                prev["last_ok"] = now
                prev["last_checked"] = now
                if res.exit_ip:
                    prev["exit_ip"] = res.exit_ip
                if res.targets:
                    prev.setdefault("targets", {}).update(res.targets)
                prev["score"] = compute_score(prev)
            else:
                entry = {
                    "url": res.url,
                    "protocol": res.protocol,
                    "host": res.host,
                    "port": res.port,
                    "source": res.source,
                    "tier": res.tier,
                    "exit_ip": res.exit_ip,
                    "latency_ms": res.latency_ms,
                    "ok_count": 1,
                    "fail_count": 0,
                    "consecutive_fails": 0,
                    "first_seen": now,
                    "last_ok": now,
                    "last_checked": now,
                    "targets": res.targets,
                }
                entry["score"] = compute_score(entry)
                self.proxies[res.url] = entry
            self.dead_until.pop(res.url, None)
        else:
            prev = self.proxies.get(res.url)
            if prev:
                prev["fail_count"] = int(prev.get("fail_count", 0)) + 1
                prev["consecutive_fails"] = int(prev.get("consecutive_fails", 0)) + 1
                prev["last_checked"] = now
                prev["last_error"] = res.error
                prev["score"] = compute_score(prev)
                if prev["consecutive_fails"] >= self.settings.max_consecutive_fails:
                    self.proxies.pop(res.url, None)
                    self.dead_until[res.url] = now + self.settings.dead_cache_minutes * 60.0
            else:
                self.dead_until[res.url] = now + self.settings.dead_cache_minutes * 60.0

    async def harvest_once(self) -> dict[str, Any]:
        if self.harvest_lock.locked():
            return {"skipped": True, "reason": "harvest already in progress"}
        async with self.harvest_lock:
            self.harvesting = True
            started = time.perf_counter()
            now = time.time()
            try:
                async with self.lock:
                    self._prune_dead_cache(now)
                    exclude = set(self.proxies.keys()) | set(self.dead_until.keys())

                # target_pool_size == 0 and max_pool_size == 0 means truly unlimited
                hard_cap = self.settings.max_pool_size if self.settings.max_pool_size > 0 else 0
                if self.settings.target_pool_size > 0:
                    target_cap = min(hard_cap, self.settings.target_pool_size) if hard_cap > 0 else self.settings.target_pool_size
                else:
                    target_cap = hard_cap  # 0 = unlimited

                candidates, s_stats = await fetch_all_sources(
                    extra_sources=self.settings.extra_sources,
                    max_total=self.settings.max_candidates_per_cycle,
                    exclude_urls=exclude,
                )
                self.source_stats = s_stats

                wave_size = max(200, self.settings.harvest_wave_size)
                waves = [candidates[i:i + wave_size] for i in range(0, len(candidates), wave_size)]
                total_tcp_ok = 0
                total_http_checked = 0
                total_added = 0
                scanned_candidates = 0

                self.harvest_progress = {
                    "waves_total": len(waves),
                    "waves_done": 0,
                    "total_candidates": len(candidates),
                    "scanned_candidates": 0,
                    "tcp_passed": 0,
                    "http_checked": 0,
                    "newly_added": 0,
                }

                for w_idx, wave in enumerate(waves, 1):
                    async with self.lock:
                        cur_alive = len(self.proxies)
                    if target_cap > 0 and cur_alive >= target_cap:
                        break

                    # Stage 1: fast async TCP pre-filter for this wave
                    tcp_ok = await tcp_prefilter(
                        wave,
                        timeout=self.settings.tcp_timeout,
                        concurrency=self.settings.tcp_concurrency,
                    )
                    tcp_ok_urls = {c.url for c in tcp_ok}
                    scanned_candidates += len(wave)
                    total_tcp_ok += len(tcp_ok)
                    dead_exp = time.time() + self.settings.dead_cache_minutes * 60.0
                    async with self.lock:
                        for c in wave:
                            if c.url not in tcp_ok_urls and c.url not in self.proxies:
                                self.dead_until[c.url] = dead_exp

                    self.harvest_progress.update({
                        "waves_done": w_idx - 1,
                        "scanned_candidates": scanned_candidates,
                        "tcp_passed": total_tcp_ok,
                    })

                    # Stage 2: real HTTPS (+ SOCKS4) + optional target probes with live streaming commit
                    wave_need = max(1, target_cap - cur_alive) if target_cap > 0 else None
                    streamed_urls: set[str] = set()

                    async def _on_result(res: CheckResult) -> None:
                        nonlocal total_http_checked, total_added
                        streamed_urls.add(res.url)
                        total_http_checked += 1
                        ts = time.time()
                        async with self.lock:
                            was_present = res.url in self.proxies
                            self._apply_check_result(res, ts)
                            if res.ok and not was_present:
                                total_added += 1
                        self.harvest_progress["http_checked"] = total_http_checked
                        self.harvest_progress["newly_added"] = total_added

                    checked = await self.checker.verify_batch(
                        tcp_ok,
                        http_timeout=self.settings.http_timeout,
                        target_probes=self.settings.target_probes,
                        concurrency=self.settings.check_concurrency,
                        stop_after_ok=wave_need,
                        on_result=_on_result,
                    )

                    # Apply any results not already streamed (e.g. unit-test mocks that return results directly)
                    now_wave = time.time()
                    async with self.lock:
                        for res in checked:
                            if res.url in streamed_urls:
                                continue
                            total_http_checked += 1
                            was_present = res.url in self.proxies
                            self._apply_check_result(res, now_wave)
                            if res.ok and not was_present:
                                total_added += 1
                        # Keep dead_until bounded in RAM (150k strings ~15 MB)
                        if len(self.dead_until) > 150000:
                            for k in list(self.dead_until.keys())[:40000]:
                                self.dead_until.pop(k, None)
                        # Trim only when an explicit cap is configured (0 = unlimited)
                        if self.settings.target_pool_size > 0:
                            trim_cap = int(self.settings.target_pool_size * 1.5)
                            if hard_cap > 0:
                                trim_cap = min(hard_cap, trim_cap)
                        else:
                            trim_cap = hard_cap
                        if trim_cap > 0 and len(self.proxies) > trim_cap:
                            ranked = sorted(self.proxies.values(), key=lambda x: (-x.get("score", 0), x.get("latency_ms", 99999)))
                            self.proxies = {x["url"]: x for x in ranked[:trim_cap]}

                    self.harvest_progress.update({
                        "waves_done": w_idx,
                        "http_checked": total_http_checked,
                        "newly_added": total_added,
                    })
                    await self.save()

                now_end = time.time()
                dur_ms = round((time.perf_counter() - started) * 1000)
                self.last_harvest_at = now_end
                self.last_harvest_duration_ms = dur_ms
                self.last_harvest_summary = {
                    "fetched_candidates": len(candidates),
                    "scanned_candidates": scanned_candidates,
                    "tcp_passed": total_tcp_ok,
                    "http_checked": total_http_checked,
                    "newly_added": total_added,
                    "total_alive": len(self.proxies),
                    "duration_ms": dur_ms,
                }
                logger.info("harvest complete: %s", self.last_harvest_summary)
                return self.last_harvest_summary
            finally:
                self.harvesting = False
                self.harvest_progress = {}

    async def recheck_once(self) -> dict[str, Any]:
        if self.recheck_lock.locked():
            return {"skipped": True, "reason": "recheck already in progress"}
        async with self.recheck_lock:
            self.rechecking = True
            started = time.perf_counter()
            try:
                async with self.lock:
                    entries = list(self.proxies.values())
                if not entries:
                    return {"checked": 0, "alive": 0, "evicted": 0}
                candidates = [
                    Candidate(
                        url=e["url"],
                        protocol=e["protocol"],
                        host=e["host"],
                        port=int(e["port"]),
                        source=e.get("source", "cache"),
                        tier=int(e.get("tier", 1)),
                    )
                    for e in entries
                ]
                results = await self.checker.verify_batch(
                    candidates,
                    http_timeout=self.settings.http_timeout,
                    target_probes=self.settings.target_probes,
                    concurrency=min(100, self.settings.check_concurrency),
                )
                now = time.time()
                before = len(entries)
                async with self.lock:
                    for res in results:
                        self._apply_check_result(res, now)
                    after = len(self.proxies)
                await self.save()
                self.last_recheck_at = now
                if after < self.settings.min_alive_proxies:
                    self._wake_harvest.set()
                summary = {
                    "checked": len(results),
                    "passed": sum(1 for r in results if r.ok),
                    "alive": after,
                    "evicted": max(0, before - after),
                    "duration_ms": round((time.perf_counter() - started) * 1000),
                }
                logger.info("recheck complete: %s", summary)
                return summary
            finally:
                self.rechecking = False

    async def record_feedback(
        self,
        proxy_url: str,
        ok: bool,
        target: str | None = None,
        latency_ms: int | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        now = time.time()
        trigger_harvest = False
        async with self.lock:
            entry = self.proxies.get(proxy_url)
            if not entry:
                return {"found": False}
            if ok:
                entry["ok_count"] = int(entry.get("ok_count", 0)) + 1
                entry["consecutive_fails"] = 0
                entry["last_ok"] = now
                if isinstance(latency_ms, (int, float)) and latency_ms > 0:
                    entry["latency_ms"] = round(entry.get("latency_ms", latency_ms) * 0.7 + latency_ms * 0.3)
                if target:
                    entry.setdefault("targets", {})[target.lower()] = {"ok": True, "latency_ms": latency_ms or entry["latency_ms"]}
                entry["score"] = compute_score(entry)
                evicted = False
            else:
                entry["fail_count"] = int(entry.get("fail_count", 0)) + 1
                entry["consecutive_fails"] = int(entry.get("consecutive_fails", 0)) + 1
                entry["last_error"] = reason[:200]
                if target:
                    entry.setdefault("targets", {})[target.lower()] = {"ok": False, "error": reason[:120]}
                entry["score"] = compute_score(entry)
                evicted = False
                if entry["consecutive_fails"] >= self.settings.max_consecutive_fails:
                    self.proxies.pop(proxy_url, None)
                    self.dead_until[proxy_url] = now + self.settings.dead_cache_minutes * 60.0
                    evicted = True
                    if len(self.proxies) < self.settings.min_alive_proxies:
                        trigger_harvest = True
        if trigger_harvest:
            self._wake_harvest.set()
        return {"found": True, "evicted": evicted, "alive": len(self.proxies)}

    def query(
        self,
        protocol: str = "all",
        target: str | None = None,
        max_latency: int | None = None,
        min_score: float = 0.0,
        limit: int = 0,
        exclude: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        proto_raw = (protocol or "all").strip().lower()
        proto_set = None if proto_raw in ("", "all", "*") else {p.strip() for p in proto_raw.split(",") if p.strip()}
        target_f = (target or "").strip().lower()
        excl = exclude or set()
        matched = []
        for entry in self.proxies.values():
            if entry["url"] in excl:
                continue
            if proto_set is not None and entry.get("protocol") not in proto_set:
                continue
            if target_f:
                tinfo = (entry.get("targets") or {}).get(target_f)
                if not tinfo or not tinfo.get("ok"):
                    continue
            if max_latency is not None and entry.get("latency_ms", 999999) > max_latency:
                continue
            if entry.get("score", 0.0) < min_score:
                continue
            matched.append(entry)
        matched.sort(key=lambda x: (-x.get("score", 0.0), x.get("latency_ms", 999999)))
        return matched if limit <= 0 else matched[:limit]

    async def next_proxy(
        self,
        protocol: str = "all",
        target: str | None = None,
        max_latency: int | None = None,
        min_score: float = 0.0,
        exclude: set[str] | None = None,
    ) -> dict[str, Any] | None:
        async with self.lock:
            items = self.query(
                protocol=protocol,
                target=target,
                max_latency=max_latency,
                min_score=min_score,
                limit=0,
                exclude=exclude,
            )
            if not items:
                return None
            # Rotate across top 75% healthy cohort (min 20) so large pools spread load across all good IPs
            cohort_size = len(items) if len(items) <= 20 else max(20, int(len(items) * 0.75))
            cohort = items[:cohort_size]
            chosen = cohort[self.rr_cursor % len(cohort)]
            self.rr_cursor = (self.rr_cursor + 1) % max(1, len(cohort))
            return dict(chosen)

    def stats(self) -> dict[str, Any]:
        entries = list(self.proxies.values())
        by_proto: dict[str, int] = {}
        by_target: dict[str, int] = {k: 0 for k in self.settings.target_probes}
        for e in entries:
            p = e.get("protocol", "unknown")
            by_proto[p] = by_proto.get(p, 0) + 1
            for tname, tinfo in (e.get("targets") or {}).items():
                if isinstance(tinfo, dict) and tinfo.get("ok"):
                    by_target[tname] = by_target.get(tname, 0) + 1
        avg_lat = round(sum(e.get("latency_ms", 0) for e in entries) / len(entries)) if entries else None
        return {
            "alive": len(entries),
            "target_pool_size": self.settings.target_pool_size,
            "max_pool_size": self.settings.max_pool_size,
            "min_alive_proxies": self.settings.min_alive_proxies,
            "dead_cached": len(self.dead_until),
            "avg_latency_ms": avg_lat,
            "by_protocol": by_proto,
            "by_target": by_target,
            "configured_targets": list(self.settings.target_probes.keys()),
            "harvesting": self.harvesting,
            "harvest_progress": self.harvest_progress,
            "rechecking": self.rechecking,
            "last_harvest_at": self.last_harvest_at,
            "last_harvest_duration_ms": self.last_harvest_duration_ms,
            "last_harvest_summary": self.last_harvest_summary,
            "last_recheck_at": self.last_recheck_at,
            "sources_total": len(self.source_stats),
            "sources_ok": sum(1 for s in self.source_stats if s.get("ok")),
            "sources_total_fetched": sum(int(s.get("fetched", 0)) for s in self.source_stats),
        }

    async def harvest_loop(self) -> None:
        # Initial harvest shortly after startup if pool is unlimited or below target
        await asyncio.sleep(1)
        need_initial = self.settings.target_pool_size == 0 or len(self.proxies) < self.settings.target_pool_size
        if need_initial:
            try:
                await self.harvest_once()
            except Exception as exc:
                logger.exception("initial harvest failed: %s", exc)
        while True:
            self._wake_harvest.clear()
            try:
                await asyncio.wait_for(
                    self._wake_harvest.wait(),
                    timeout=self.settings.harvest_interval_minutes * 60.0,
                )
            except asyncio.TimeoutError:
                pass
            try:
                await self.harvest_once()
            except Exception as exc:
                logger.exception("periodic harvest failed: %s", exc)

    async def recheck_loop(self) -> None:
        while True:
            await asyncio.sleep(self.settings.recheck_interval_minutes * 60.0)
            try:
                await self.recheck_once()
            except Exception as exc:
                logger.exception("periodic recheck failed: %s", exc)

    def shutdown(self) -> None:
        self.checker.shutdown()
