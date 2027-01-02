"""
定时实测并自动筛选高速低风控的纯 Cloudflare ProxyIP 优选节点：
1. 通过 DoH（dns.google / cloudflare-dns）动态拉取最新 ProxyIP 池（US/JP/SG/KR/DE/Oracle）及 bpb 种子；
2. 结合用户的纯 CF Pages/Workers 后端（ygwr / lus / ctsfc）生成候选节点并用 Mihomo 并发探活；
3. 对存活节点逐一实测 YouTube 真实播放可用性（playabilityStatus=OK，剔除 LOGIN_REQUIRED 风控）与播放器 JS 下行吞吐；
4. 选出实测最快且零风控的前 N 个节点，校验后写入 Cloudflare KV (yt5:pool:v1) 与仓库 sub/cf-clean.yaml。
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone

import yaml

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("cf_clean_monitor")

MIHOMO_VERSION = os.getenv("MIHOMO_VERSION", "v1.19.36")
KV_KEY = os.getenv("CF_KV_KEY", "yt5:pool:v1")
BPB_SEED_URL = os.getenv("BPB_SEED_URL", "https://b.cuagei.nyc.mn/yml/bpb.yaml")
OUTPUT_YAML_PATH = os.getenv("CF_CLEAN_OUTPUT", "sub/cf-clean.yaml")
TOP_N = int(os.getenv("CF_TOP_N", "8"))
MAX_ALIVE_TO_BENCH = int(os.getenv("CF_MAX_BENCH", "24"))
IOS_USER_AGENT = "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)"

DOH_PROXYIP_SOURCES: tuple[tuple[str, str], ...] = (
    ("JP", "ProxyIP.JP.CMLiussss.net"),
    ("US", "ProxyIP.US.CMLiussss.net"),
    ("SG", "ProxyIP.SG.CMLiussss.net"),
    ("KR", "ProxyIP.KR.CMLiussss.net"),
    ("DE", "ProxyIP.DE.CMLiussss.net"),
    ("JP-FX", "proxyip.jp.fxxk.dedyn.io"),
    ("Oracle", "proxyip.oracle.fxxk.dedyn.io"),
)


@dataclass(frozen=True)
class CfBackend:
    """描述单个纯 Cloudflare Workers/Pages 传输后端模板。"""

    tag: str
    protocol: str
    server: str
    host: str
    secret: str


DEFAULT_BACKENDS: tuple[CfBackend, ...] = (
    CfBackend(
        tag="ygwr",
        protocol="ss",
        server="www.wto.org",
        host="ss.ygwr.nyc.mn",
        secret="76B3787C-4A5D-4D9B-A678-7DF0EEEA36A8",
    ),
    CfBackend(
        tag="lus",
        protocol="ss",
        server="icook.tw",
        host="ss.lus.kdns.fr",
        secret="44821265-7EA3-2132-FF7E-2C97737FF868",
    ),
    CfBackend(
        tag="ctsfc",
        protocol="vless",
        server="www.visa.com.sg",
        host="cf.cts.kdns.fr",
        secret="eb007be6-8c82-44eb-83b1-f530b006e222",
    ),
)


def ensure_mihomo(workdir: str) -> str:
    """下载或复用 linux-amd64 Mihomo 二进制"""
    bin_path = os.path.join(workdir, "mihomo")
    if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
        return bin_path
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{MIHOMO_VERSION}/mihomo-linux-amd64-{MIHOMO_VERSION}.gz"
    logger.info("Downloading mihomo %s from %s", MIHOMO_VERSION, url)
    req = urllib.request.Request(url, headers={"User-Agent": "cf-clean-monitor/2.0"})
    gz_data = urllib.request.urlopen(req, timeout=60).read()
    with open(bin_path, "wb") as f:
        f.write(gzip.decompress(gz_data))
    os.chmod(bin_path, 0o755)
    return bin_path


def query_doh_a_records(domain: str) -> list[str]:
    """通过 Google / Cloudflare JSON DoH 查询指定域名的 A 记录 IPv4 列表"""
    endpoints = (
        (f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type=A", {"Accept": "application/json"}),
        (f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=A", {"Accept": "application/dns-json"}),
    )
    ipv4_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
    for url, headers in endpoints:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cf-clean-monitor/2.0", **headers})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            ips: list[str] = []
            for ans in data.get("Answer") or []:
                if int(ans.get("type", 0)) == 1:
                    ip = str(ans.get("data", "")).strip()
                    if ipv4_re.match(ip) and ip not in ips:
                        ips.append(ip)
            if ips:
                return ips
        except Exception as exc:
            logger.warning("DoH lookup failed for %s via %s: %s", domain, url, exc)
    return []


def fetch_bpb_seed_proxyips(bpb_url: str = BPB_SEED_URL) -> list[tuple[str, str]]:
    """可选从现有 bpb.yaml 订阅抽取已配置的 proxyip 作为补充种子"""
    if not bpb_url:
        return []
    try:
        req = urllib.request.Request(bpb_url, headers={"User-Agent": "clash.meta/1.19.36"})
        raw = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="replace")
        parsed = yaml.safe_load(raw) or {}
        seeds: list[tuple[str, str]] = []
        for p in parsed.get("proxies") or []:
            path = str((p.get("plugin-opts") or {}).get("path") or (p.get("ws-opts") or {}).get("path") or "")
            m = re.search(r"proxyip=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(?::\d+)?)", path, re.IGNORECASE)
            if m:
                ip_port = m.group(1) if ":" in m.group(1) else f"{m.group(1)}:443"
                seeds.append(("Seed", ip_port))
        return seeds
    except Exception as exc:
        logger.warning("Failed to fetch bpb seed URL %s: %s", bpb_url, exc)
        return []


def gather_proxyip_candidates() -> list[tuple[str, str]]:
    """聚合多区域 DoH ProxyIP 与种子节点并按 IP:Port 去重"""
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    with ThreadPoolExecutor(max_workers=len(DOH_PROXYIP_SOURCES)) as ex:
        results = list(ex.map(lambda item: (item[0], item[1], query_doh_a_records(item[1])), DOH_PROXYIP_SOURCES))

    for region, domain, ips in results:
        logger.info("DoH %s (%s) -> %d A records", region, domain, len(ips))
        for ip in ips:
            ip_port = f"{ip}:443"
            if ip_port not in seen:
                seen.add(ip_port)
                candidates.append((region, ip_port))

    for region, ip_port in fetch_bpb_seed_proxyips():
        if ip_port not in seen:
            seen.add(ip_port)
            candidates.append((region, ip_port))

    return candidates


def build_cf_node(name: str, backend: CfBackend, proxyip: str) -> dict:
    """根据 Cloudflare 后端模板与指定 ProxyIP 构造 Clash/Mihomo 节点字典"""
    if backend.protocol == "ss":
        return {
            "name": name,
            "type": "ss",
            "server": backend.server,
            "port": 443,
            "cipher": "none",
            "password": backend.secret,
            "udp": False,
            "plugin": "v2ray-plugin",
            "plugin-opts": {
                "mode": "websocket",
                "host": backend.host,
                "path": f"/{backend.secret}/?ed=2560&proxyip={proxyip}",
                "tls": True,
                "mux": False,
                "skip-cert-verify": True,
            },
            "client-fingerprint": "chrome",
        }
    return {
        "name": name,
        "type": "vless",
        "server": backend.server,
        "port": 443,
        "uuid": backend.secret,
        "tls": True,
        "udp": False,
        "skip-cert-verify": False,
        "alpn": ["http/1.1"],
        "servername": backend.host,
        "client-fingerprint": "chrome",
        "network": "ws",
        "ws-opts": {
            "path": f"/proxyip={proxyip}",
            "headers": {"Host": backend.host},
        },
    }


def build_candidate_nodes(
    proxyip_list: list[tuple[str, str]],
    backends: tuple[CfBackend, ...] = DEFAULT_BACKENDS,
    max_candidates: int = 90,
) -> list[dict]:
    """为各地区 ProxyIP 轮流分配不同 CF 后端域名，兼顾多入口冗余与单批次测速预算"""
    if not proxyip_list or not backends:
        return []

    # 按地区交错重排，避免单个区域占据全部测速名额
    by_region: dict[str, list[tuple[str, str]]] = {}
    for region, ip_port in proxyip_list:
        by_region.setdefault(region, []).append((region, ip_port))

    interleaved: list[tuple[str, str]] = []
    idx = 0
    while len(interleaved) < max_candidates:
        added = False
        for region in by_region:
            bucket = by_region[region]
            if idx < len(bucket):
                interleaved.append(bucket[idx])
                added = True
                if len(interleaved) >= max_candidates:
                    break
        if not added:
            break
        idx += 1

    nodes: list[dict] = []
    for i, (region, ip_port) in enumerate(interleaved):
        backend = backends[i % len(backends)]
        short_ip = ".".join(ip_port.split(":")[0].split(".")[-2:])
        node_name = f"CF-{backend.tag}-{region}-{short_ip}#{i + 1}"
        nodes.append(build_cf_node(node_name, backend, ip_port))
    return nodes


def api_req(direct_opener, api_base: str, method: str, path: str, payload=None, timeout: int = 10) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(f"{api_base}{path}", data=data, headers=hdrs, method=method)
    with direct_opener.open(req, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", errors="replace")


def pick_stream_url(player_data: dict) -> str | None:
    """从 InnerTube player 响应中挑选体积最大的可直连媒体流 URL。"""
    sd = player_data.get("streamingData") or {}
    candidates: list[tuple[int, str]] = []
    for key in ("adaptiveFormats", "formats"):
        for item in sd.get(key) or []:
            url = str(item.get("url") or "").strip()
            if not url:
                continue
            try:
                size = int(item.get("contentLength") or 0)
            except (TypeError, ValueError):
                size = 0
            candidates.append((size, url))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def fetch_innertube_ios_details(opener: urllib.request.OpenerDirector) -> tuple[bool, str, str | None, int]:
    """校验 InnerTube IOS 免登录起播状态，并返回直连流地址与 TTFB(ms)。"""
    payload = json.dumps(
        {
            "videoId": "jNQXAC9IVRw",
            "context": {
                "client": {
                    "clientName": "IOS",
                    "clientVersion": "20.10.4",
                    "hl": "zh-CN",
                }
            },
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://www.youtube.com/youtubei/v1/player",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": IOS_USER_AGENT,
            "Connection": "close",
        },
    )
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=8) as resp:
            ttfb_ms = int((time.perf_counter() - t0) * 1000)
            if resp.status != 200:
                return False, f"ios_http_{resp.status}", None, ttfb_ms
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        status = str((data.get("playabilityStatus") or {}).get("status", ""))
        if status != "OK":
            return False, f"ios_{status or 'unknown'}", None, ttfb_ms
        return True, "ok", pick_stream_url(data), ttfb_ms
    except urllib.error.HTTPError as exc:
        ttfb_ms = int((time.perf_counter() - t0) * 1000)
        return False, f"ios_http_{exc.code}", None, ttfb_ms
    except Exception as exc:
        ttfb_ms = int((time.perf_counter() - t0) * 1000)
        return False, f"ios_err:{exc}", None, ttfb_ms


def check_innertube_ios(opener: urllib.request.OpenerDirector) -> tuple[bool, str]:
    """校验 InnerTube IOS 客户端免登录起播状态（防止风控拦截移动/电视端播放）。"""
    ok, reason, _, _ = fetch_innertube_ios_details(opener)
    return ok, reason


def measure_youtube_through_proxy(proxy_port: int) -> tuple[bool, float, int, str]:
    """
    通过本地 Mihomo 端口实测 YouTube 播放可用性与媒体流吞吐:
    1. 直接调用 InnerTube IOS /youtubei/v1/player 校验 playabilityStatus=OK（避免高频抓取 /watch HTML 触发 429）
    2. 从响应的 streamingData 取真实 googlevideo 媒体流（Range 分片至多 1.8MB）测真实下行吞吐 (KB/s)
    返回: (passed, kbps, ttfb_ms, reason)
    """
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}", "https": f"http://127.0.0.1:{proxy_port}"})
    )
    ios_ok, ios_reason, stream_url, ttfb_ms = fetch_innertube_ios_details(opener)
    if not ios_ok:
        return False, 0.0, ttfb_ms, ios_reason

    dl_url = stream_url or "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
    headers = {"User-Agent": IOS_USER_AGENT, "Connection": "close"}
    if stream_url:
        headers["Range"] = "bytes=0-1800000"

    total_bytes = 0
    t_dl = time.perf_counter()
    try:
        req2 = urllib.request.Request(dl_url, headers=headers)
        with opener.open(req2, timeout=10) as r2:
            if r2.status not in (200, 206):
                return False, 0.0, ttfb_ms, f"stream_http_{r2.status}"
            while total_bytes < 1_800_000:
                chunk = r2.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
    except urllib.error.HTTPError as exc:
        if total_bytes < 50_000:
            return False, 0.0, ttfb_ms, f"stream_http_{exc.code}"
    except Exception as exc:
        if total_bytes < 50_000:
            return False, 0.0, ttfb_ms, f"asset_err:{exc}"

    if total_bytes < 10_000:
        return False, 0.0, ttfb_ms, "stream_too_small"
    dl_sec = max(0.05, time.perf_counter() - t_dl)
    kbps = round((total_bytes / 1024.0) / dl_sec, 1)
    return True, kbps, ttfb_ms, "ok"


def extract_backend_tag(node_name: str) -> str:
    """从 CF-<backend>-... 节点名中提取后端标识，供交错调度与 429 熔断使用。"""
    parts = node_name.split("-")
    return parts[1] if len(parts) >= 3 and parts[0] == "CF" else "default"


def interleave_alive_by_backend(alive: list[tuple[str, int]]) -> list[tuple[str, int]]:
    """按 CF 后端轮转交错重排存活节点，避免单后端短时高频请求触发 YouTube 429。"""
    buckets: dict[str, list[tuple[str, int]]] = {}
    for item in alive:
        buckets.setdefault(extract_backend_tag(item[0]), []).append(item)

    result: list[tuple[str, int]] = []
    idx = 0
    while True:
        added = False
        for items in buckets.values():
            if idx < len(items):
                result.append(items[idx])
                added = True
        if not added:
            break
        idx += 1
    return result


def select_top_clean_nodes(passed: list[dict], limit: int = TOP_N) -> list[dict]:
    """
    按真实吞吐降序（兼顾低 TTFB）选出 Top N 干净节点，并优先覆盖不同 CF 后端以提升容灾能力。
    """
    if not passed:
        return []

    ranked = sorted(passed, key=lambda x: (-x["kbps"], x["ttfb_ms"], x["delay_ms"]))
    chosen: list[dict] = []
    seen_names: set[str] = set()

    # 首轮先尽量保证每个后端至少有 1 个最快节点上榜，随后再按纯速度补满
    seen_backends: set[str] = set()
    for item in ranked:
        tag = item["name"].split("-")[1] if "-" in item["name"] else "cf"
        if tag not in seen_backends:
            chosen.append(item)
            seen_names.add(item["name"])
            seen_backends.add(tag)
            if len(chosen) >= limit:
                return chosen

    for item in ranked:
        if item["name"] in seen_names:
            continue
        chosen.append(item)
        seen_names.add(item["name"])
        if len(chosen) >= limit:
            break

    # 最终按吞吐从高到低排列，确保 fallback 首位即实测最快干净节点
    chosen.sort(key=lambda x: (-x["kbps"], x["ttfb_ms"]))
    return chosen


def write_kv(payload: dict, account_id: str, kv_id: str, api_token: str):
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/storage/kv/namespaces/{kv_id}/values/{KV_KEY}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read().decode("utf-8"))
        if not res.get("success"):
            raise RuntimeError(f"KV write failed: {res}")
        logger.info("Successfully wrote %s to Cloudflare KV (%s)", KV_KEY, kv_id)


def write_repo_subscription(provider_yaml: str, output_path: str = OUTPUT_YAML_PATH):
    """同步输出标准 Clash provider 文件到仓库，作为 KV 之外的静态备份源"""
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(provider_yaml)
    logger.info("Wrote clean CF subscription YAML to %s", output_path)


def validate_provider_yaml(mihomo_bin: str, workdir: str, provider_yaml: str):
    """使用 Mihomo 内核按 fallback 模式校验生成订阅，确保客户端可直接加载"""
    prov_dir = os.path.join(workdir, "val_prov")
    os.makedirs(prov_dir, exist_ok=True)
    with open(os.path.join(prov_dir, "sub-warp.yaml"), "w", encoding="utf-8") as f:
        f.write(provider_yaml)
    val_cfg = {
        "mixed-port": 17900,
        "mode": "rule",
        "proxy-providers": {"sub-warp": {"type": "file", "path": "./sub-warp.yaml"}},
        "proxy-groups": [
            {
                "name": "YouTube-CF优选",
                "type": "fallback",
                "url": "https://www.youtube.com/generate_204",
                "interval": 600,
                "use": ["sub-warp"],
            }
        ],
        "rules": ["MATCH,YouTube-CF优选"],
    }
    val_path = os.path.join(prov_dir, "val.yaml")
    with open(val_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(val_cfg, f, allow_unicode=True, sort_keys=False, width=4096)
    vres = subprocess.run([mihomo_bin, "-t", "-d", prov_dir, "-f", val_path], capture_output=True, text=True)
    if vres.returncode != 0:
        raise RuntimeError(f"Final provider validation failed: {vres.stdout}\n{vres.stderr}")


def handle_empty_yt_passed(fail_on_empty: bool | None = None) -> None:
    """当本轮无候选节点通过防风控检测时，默认保留既有 KV/订阅并优雅退出，避免反复触发 CI 告警邮件。"""
    if fail_on_empty is None:
        fail_on_empty = os.getenv("CF_FAIL_ON_EMPTY", "0").strip() in ("1", "true", "TRUE", "yes")
    msg = "Zero CF ProxyIP candidates passed YouTube anti-bot playability check; keeping existing pool unchanged"
    if fail_on_empty:
        raise RuntimeError(msg)
    logger.warning(msg)


def main():
    dry_run = os.getenv("DRY_RUN", "0") == "1"
    cf_api_token = os.getenv("CF_API_TOKEN", "").strip()
    cf_account_id = os.getenv("CF_ACCOUNT_ID", "").strip()
    cf_kv_id = os.getenv("CF_KV_ID", "").strip()
    if not dry_run and not (cf_api_token and cf_account_id and cf_kv_id):
        raise RuntimeError("Missing CF_API_TOKEN / CF_ACCOUNT_ID / CF_KV_ID environment variables")

    workdir = tempfile.mkdtemp(prefix="cf_clean_")
    proc = None
    try:
        mihomo_bin = ensure_mihomo(workdir)
        proxyip_cands = gather_proxyip_candidates()
        if not proxyip_cands:
            raise RuntimeError("No dynamic ProxyIP candidates resolved from DoH sources")

        cand_nodes = build_candidate_nodes(proxyip_cands)
        logger.info("Built %d candidate CF ProxyIP nodes from %d unique endpoints", len(cand_nodes), len(proxyip_cands))

        test_cfg = {
            "mixed-port": 17899,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "ipv6": False,
            "external-controller": "127.0.0.1:19099",
            "proxies": cand_nodes,
            "proxy-groups": [
                {
                    "name": "TEST-OUT",
                    "type": "select",
                    "proxies": [p["name"] for p in cand_nodes],
                }
            ],
            "rules": ["MATCH,TEST-OUT"],
        }
        cfg_path = os.path.join(workdir, "test_config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(test_cfg, f, allow_unicode=True, sort_keys=False, width=4096)

        chk = subprocess.run([mihomo_bin, "-t", "-d", workdir, "-f", cfg_path], capture_output=True, text=True)
        if chk.returncode != 0:
            raise RuntimeError(f"mihomo -t failed: {chk.stdout}\n{chk.stderr}")

        proc = subprocess.Popen([mihomo_bin, "-d", workdir, "-f", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        api_base = "http://127.0.0.1:19099"
        for _ in range(30):
            try:
                api_req(direct_opener, api_base, "GET", "/proxies", timeout=2)
                break
            except Exception:
                time.sleep(0.4)

        def check_delay(node_name: str, timeout_ms: int) -> tuple[str, int | None]:
            try:
                q = f"/proxies/{urllib.parse.quote(node_name, safe='')}/delay?timeout={timeout_ms}&url={urllib.parse.quote('https://www.youtube.com/generate_204', safe='')}"
                _, bd = api_req(direct_opener, api_base, "GET", q, timeout=int(timeout_ms / 1000) + 3)
                return node_name, int(json.loads(bd).get("delay"))
            except Exception:
                return node_name, None

        # 1) 并发探活所有 CF ProxyIP 候选节点
        with ThreadPoolExecutor(max_workers=12) as ex:
            delays = list(ex.map(lambda p: check_delay(p["name"], 4500), cand_nodes))
        alive = sorted([(n, ms) for n, ms in delays if ms], key=lambda x: x[1])
        logger.info("Alive CF ProxyIP candidates (%d/%d): %s", len(alive), len(cand_nodes), alive[:15])
        if not alive:
            raise RuntimeError("All CF ProxyIP candidates failed delay check")

        # 2) 按后端交错后逐一做 InnerTube IOS 起播与流媒体吞吐实测（隔离连接并内置 429 熔断）
        node_map = {p["name"]: p for p in cand_nodes}
        yt_passed: list[dict] = []
        consecutive_429: dict[str, int] = {}
        probe_candidates = interleave_alive_by_backend(alive)[:MAX_ALIVE_TO_BENCH]
        for n, delay_ms in probe_candidates:
            tag = extract_backend_tag(n)
            if consecutive_429.get(tag, 0) >= 2:
                logger.info("Skip %-24s | backend=%s cooled down after 429", n, tag)
                continue
            api_req(direct_opener, api_base, "PUT", "/proxies/TEST-OUT", {"name": n})
            try:
                api_req(direct_opener, api_base, "DELETE", "/connections")
            except Exception as exc:
                logger.debug("Ignore delete connections error: %s", exc)
            ok, kbps, ttfb_ms, reason = measure_youtube_through_proxy(17899)
            logger.info("YT probe %-24s | delay=%4dms | ok=%-5s | kbps=%7.1f | ttfb=%4dms | %s", n, delay_ms, ok, kbps, ttfb_ms, reason)
            if ok:
                consecutive_429[tag] = 0
                yt_passed.append({"name": n, "kbps": kbps, "ttfb_ms": ttfb_ms, "delay_ms": delay_ms, "node": node_map[n]})
            elif "429" in reason:
                consecutive_429[tag] = consecutive_429.get(tag, 0) + 1
            else:
                consecutive_429[tag] = 0
            time.sleep(0.3)

        if not yt_passed:
            handle_empty_yt_passed()
            return

        top_items = select_top_clean_nodes(yt_passed, limit=TOP_N)
        selected_nodes = [dict(item["node"]) for item in top_items]
        summary = [
            {
                "name": item["name"],
                "kbps": item["kbps"],
                "ttfb_ms": item["ttfb_ms"],
                "delay_ms": item["delay_ms"],
            }
            for item in top_items
        ]

        provider_yaml = yaml.safe_dump({"proxies": selected_nodes}, allow_unicode=True, sort_keys=False, width=4096)
        validate_provider_yaml(mihomo_bin, workdir, provider_yaml)

        if not dry_run:
            write_repo_subscription(provider_yaml, OUTPUT_YAML_PATH)
            kv_payload = {
                "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "carrier_count": 0,
                "yt5_count": len(selected_nodes),
                "mode": "cf-clean-proxyip",
                "summary": summary,
                "yaml": provider_yaml,
            }
            write_kv(kv_payload, cf_account_id, cf_kv_id, cf_api_token)
        logger.info("Done! Top %d clean CF ProxyIP summary: %s", len(summary), json.dumps(summary, ensure_ascii=False))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
