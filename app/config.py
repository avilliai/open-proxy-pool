from dataclasses import dataclass, field
from pathlib import Path
import os
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def parse_target_probes(raw: str) -> dict[str, str]:
    targets: dict[str, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        name, url = item.split("=", 1)
        name = name.strip().lower()
        url = url.strip()
        if name and url.startswith(("http://", "https://")):
            targets[name] = url
    return targets


def parse_extra_sources(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "|" in item:
            proto, url = item.split("|", 1)
            out.append((proto.strip().lower() or "http", url.strip()))
        else:
            out.append(("auto", item))
    return out


def resolve_path(raw: str | Path) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else ROOT / p


@dataclass
class Settings:
    host: str = "0.0.0.0"
    port: int = 8088
    api_key: str = ""
    admin_key: str = ""
    data_file: Path = ROOT / "data" / "verified_proxies.json"
    # 0 means unlimited full-harvest mode (bounded only by max_pool_size for RAM safety)
    target_pool_size: int = 0
    max_pool_size: int = 5000
    min_alive_proxies: int = 50
    max_candidates_per_cycle: int = 25000
    harvest_wave_size: int = 2500
    harvest_interval_minutes: float = 15.0
    recheck_interval_minutes: float = 8.0
    tcp_timeout: float = 1.2
    tcp_concurrency: int = 400
    http_timeout: float = 4.0
    check_concurrency: int = 100
    max_consecutive_fails: int = 3
    dead_cache_minutes: float = 45.0
    target_probes: dict[str, str] = field(default_factory=dict)
    extra_sources: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "Settings":
        raw_target = int(os.getenv("TARGET_POOL_SIZE", "0"))
        target_pool_size = 0 if raw_target <= 0 else max(10, raw_target)
        return cls(
            host=os.getenv("HOST", "0.0.0.0"),
            port=int(os.getenv("PORT", "8088")),
            api_key=os.getenv("API_KEY", "").strip(),
            admin_key=os.getenv("ADMIN_KEY", "").strip(),
            data_file=resolve_path(os.getenv("DATA_FILE", "data/verified_proxies.json")),
            target_pool_size=target_pool_size,
            max_pool_size=max(100, int(os.getenv("MAX_POOL_SIZE", "5000"))),
            min_alive_proxies=max(5, int(os.getenv("MIN_ALIVE_PROXIES", "50"))),
            max_candidates_per_cycle=max(100, int(os.getenv("MAX_CANDIDATES_PER_CYCLE", "25000"))),
            harvest_wave_size=max(200, int(os.getenv("HARVEST_WAVE_SIZE", "2500"))),
            harvest_interval_minutes=max(1.0, float(os.getenv("HARVEST_INTERVAL_MINUTES", "15"))),
            recheck_interval_minutes=max(1.0, float(os.getenv("RECHECK_INTERVAL_MINUTES", "8"))),
            tcp_timeout=max(0.4, float(os.getenv("TCP_TIMEOUT", "1.2"))),
            tcp_concurrency=max(10, int(os.getenv("TCP_CONCURRENCY", "400"))),
            http_timeout=max(2.0, float(os.getenv("HTTP_TIMEOUT", "4.0"))),
            check_concurrency=max(4, int(os.getenv("CHECK_CONCURRENCY", "100"))),
            max_consecutive_fails=max(1, int(os.getenv("MAX_CONSECUTIVE_FAILS", "3"))),
            dead_cache_minutes=max(5.0, float(os.getenv("DEAD_CACHE_MINUTES", "45"))),
            target_probes=parse_target_probes(os.getenv("TARGET_PROBES", "")),
            extra_sources=parse_extra_sources(os.getenv("EXTRA_SOURCE_URLS", "")),
        )
