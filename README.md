# OpenProxyPool

轻量级开源**动态免费代理池服务**：自动聚合 15 个主流公开代理源，通过「异步 TCP 极速预筛 + 真实 HTTPS 连通性与出口 IP 校验 + 可选目标站点探活」两阶段并发验证，持续维护高分可用代理，并通过标准 HTTP / TXT / JSON / 反馈接口向任意下游服务（爬虫、API 反代、自动化工具等）解耦供流。

## 核心特性

- **多源聚合（32 个内置订阅流 / 15 个上游源）**：
  - Tier 1 高信号源：`proxifly/free-proxy-list`、`roosterkid/openproxylist`、`monosans/proxy-list`、`vakhov/fresh-proxy-list`、`MuRongPIG/Proxy-Master`、`Zaeem20/FREE_PROXIES_LIST`、`proxyscrape.com` (v4 API)、`proxycompass.com`
  - Tier 2 大规模聚合源：`TheSpeedX/PROXY-List`、`hookzof/socks5_list`、`dpangestuw/Free-Proxy`、`komutan234/Proxy-List-Free`、`ErcinDedeoglu/proxies`、`gfpcom/free-proxy-list`、`sunny9577/proxy-scraper`
  - 支持 `EXTRA_SOURCE_URLS` 扩展自定义源，超大文件流式截断采样，低内存占用（适配 1 GB VPS）。
- **两阶段高吞吐波次验证（支持全量无上限模式）**：
  - Stage 1：500 并发异步 TCP 端口预筛（1.0s 超时），毫秒级剔除 75%+ 死节点；同时拒绝环回/内网/保留 IP 段防止 SSRF。
  - Stage 2：150 并发有界线程池同步验证真实 HTTPS 隧道能力与出口 IP（HTTP / SOCKS5 走 `httpx.Client`，SOCKS4 内置零依赖纯 Python TLS 校验器，防慢速蜜罐硬超时），支持通过 `TARGET_PROBES` 配置任意目标站点的专属可达性探活（如 `TARGET_PROBES=myapi=https://example.com/health`）。
  - **无上限全量波次流式入池**：默认 `TARGET_POOL_SIZE=0`、`MAX_POOL_SIZE=0`、`MAX_CANDIDATES_PER_CYCLE=0`（全部 30 路活跃源 100% 不截断拉取，按 3000/波流式扫描，节点通过即刻实时入池并落盘；`gfpcom` 百万行历史归档库自动排在 Tier 3 尾部抽样）。
- **自适应评分与动态淘汰**：
  - 综合成功率、EMA 延迟、连续成功/失败次数计算 `0–100` 健康评分；支持下游调用 `POST /api/v1/feedback` 实时上报成败并自动淘汰失效节点；存活数低于 `MIN_ALIVE_PROXIES` 时自动唤醒提前补抓。
- **开箱即用订阅接口与控制台**：
  - `GET /`：实时状态 Web 控制台
  - `GET /proxies.txt?protocol=all&target=&max_latency=&limit=0`：纯文本代理订阅（默认 `limit=0` 返回全部匹配存活代理，支持多协议逗号过滤如 `protocol=http,socks5`）
  - `GET /api/v1/proxies`：结构化 JSON 列表（按健康分和延迟排序）
  - `GET /api/v1/proxy/next?protocol=all&target=&exclude=`：动态轮询取单个可用代理
  - `POST /api/v1/feedback`：下游成功/失败反馈接口
  - `POST /api/v1/harvest` / `POST /api/v1/recheck`：手动触发抓取 / 存量复检
  - `GET /health`：服务与池健康状态

## 快速启动

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
python main.py
```

访问 `http://127.0.0.1:8088/` 查看控制台，或直接拉取 `http://127.0.0.1:8088/proxies.txt`。

## Docker 运行

```bash
docker build -t open-proxy-pool .
docker run -d -p 8088:8088 --env-file .env --name open-proxy-pool open-proxy-pool
```

## 与下游项目集成示例

```bash
# 直接拉取延迟 < 3000ms 的存活代理
curl "http://127.0.0.1:8088/proxies.txt?max_latency=3000&limit=50"

# 按特定目标探活结果拉取（需在 .env 配置 TARGET_PROBES=myapp=https://...）
curl "http://127.0.0.1:8088/proxies.txt?target=myapp&max_latency=4000"

# 动态获取下一个轮询代理（排除刚失败的代理）
curl "http://127.0.0.1:8088/api/v1/proxy/next?exclude=socks5h://1.2.3.4:1080"
```

## License

MIT
