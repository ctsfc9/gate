"""
定时实测 Cloudflare Pages WARP + VPN Gate 节点播放 YouTube 速度，
筛选纯 WireGuard (AmneziaWG) 载体 + 实测可播放 YouTube 且最快的前 5 个节点，
写入 Cloudflare KV (yt5:pool:v1) 供 dg.yaml 的 sub-warp 轻量拉取。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import yaml

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("warp_yt5")

MIHOMO_VERSION = os.getenv("MIHOMO_VERSION", "v1.19.36")
CF_API_TOKEN = os.environ["CF_API_TOKEN"]
CF_ACCOUNT_ID = os.environ["CF_ACCOUNT_ID"]
CF_KV_ID = os.environ["CF_KV_ID"]
WARP_SUB_URL = os.environ["WARP_SUB_URL"]
KV_KEY = "yt5:pool:v1"
CARRIER_GROUP = "WARP-载体"


def ensure_mihomo(workdir: str) -> str:
    """下载或复用 linux-amd64 Mihomo 二进制"""
    bin_path = os.path.join(workdir, "mihomo")
    if os.path.isfile(bin_path) and os.access(bin_path, os.X_OK):
        return bin_path
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{MIHOMO_VERSION}/mihomo-linux-amd64-{MIHOMO_VERSION}.gz"
    logger.info("Downloading mihomo %s from %s", MIHOMO_VERSION, url)
    req = urllib.request.Request(url, headers={"User-Agent": "warp-yt5-monitor/1.0"})
    gz_data = urllib.request.urlopen(req, timeout=60).read()
    with open(bin_path, "wb") as f:
        f.write(gzip.decompress(gz_data))
    os.chmod(bin_path, 0o755)
    return bin_path


def fetch_raw_sub() -> list[dict]:
    """拉取上游 WARP.yaml 订阅并提取 WireGuard + OpenVPN 节点（丢弃 MASQUE）"""
    req = urllib.request.Request(WARP_SUB_URL, headers={"User-Agent": "clash.meta/1.19.36"})
    raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", errors="replace")
    parsed = yaml.safe_load(raw)
    proxies = parsed.get("proxies") or []
    logger.info("Fetched upstream YAML: total proxies=%d", len(proxies))
    return proxies


def pick_diverse_awg(awg_nodes: list[dict], limit: int = 16) -> list[dict]:
    """优先从国内可达的 Cloudflare WARP 端点（engage.cloudflareclient.com / 162.159.* / 188.114.*）按端口分散挑选载体"""
    def china_friendly_rank(p: dict) -> int:
        peers = p.get("peers") or []
        srv = str(peers[0].get("server", "")) if peers else ""
        if srv == "engage.cloudflareclient.com":
            return 0
        if srv.startswith(("162.159.", "188.114.")):
            return 1
        return 2

    preferred = [p for p in awg_nodes if china_friendly_rank(p) <= 1]
    pool = sorted(preferred if len(preferred) >= 4 else awg_nodes, key=china_friendly_rank)

    by_port: dict[int, list[dict]] = {}
    for p in pool:
        peers = p.get("peers") or []
        port = int(peers[0].get("port", 2408)) if peers else 2408
        by_port.setdefault(port, []).append(p)
    picked: list[dict] = []
    idx = 0
    while len(picked) < limit:
        added = False
        for port in sorted(by_port.keys()):
            lst = by_port[port]
            if idx < len(lst):
                picked.append(lst[idx])
                added = True
                if len(picked) >= limit:
                    break
        if not added:
            break
        idx += 1
    return picked


def api_req(direct_opener, api_base: str, method: str, path: str, payload=None, timeout: int = 10):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(f"{api_base}{path}", data=data, headers=hdrs, method=method)
    with direct_opener.open(req, timeout=timeout) as r:
        return r.status, r.read().decode("utf-8", errors="replace")


def measure_youtube_through_proxy(proxy_port: int) -> tuple[bool, float, int, str]:
    """
    通过本地 Mihomo 端口实测 YouTube 播放可用性与下载速率:
    1. 请求 youtube.com/watch?v=jNQXAC9IVRw 校验 playabilityStatus=OK（无 LOGIN_REQUIRED/403 风控）
    2. 顺带拉取页面引用的 player base.js（至多 1.5MB）测真实下行吞吐 (KB/s)
    返回: (passed, kbps, ttfb_ms, reason)
    """
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}", "https": f"http://127.0.0.1:{proxy_port}"})
    )
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(
            "https://www.youtube.com/watch?v=jNQXAC9IVRw",
            headers={"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"},
        )
        with opener.open(req, timeout=10) as r:
            ttfb_ms = int((time.perf_counter() - t0) * 1000)
            if r.status != 200:
                return False, 0.0, ttfb_ms, f"watch_http_{r.status}"
            html = r.read(900_000).decode("utf-8", errors="replace")
    except Exception as exc:
        return False, 0.0, 9999, f"watch_err:{exc}"

    if '"status":"OK"' not in html and '"status": "OK"' not in html:
        if "LOGIN_REQUIRED" in html or "Sign in to confirm" in html:
            return False, 0.0, ttfb_ms, "youtube_bot_login_required"
        return False, 0.0, ttfb_ms, "playability_not_ok"

    # 测试真实视频播放器 JS / 资源下载速率
    m_js = re.search(r'"jsUrl":"(/s/player/[^"]+/base\.js)"', html)
    dl_url = f"https://www.youtube.com{m_js.group(1)}" if m_js else "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
    t1 = time.perf_counter()
    total_bytes = len(html.encode("utf-8"))
    try:
        req2 = urllib.request.Request(dl_url, headers={"User-Agent": ua})
        with opener.open(req2, timeout=10) as r2:
            while total_bytes < 1_800_000:
                chunk = r2.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
    except Exception as exc:
        if total_bytes < 200_000:
            return False, 0.0, ttfb_ms, f"asset_err:{exc}"
    dl_sec = max(0.05, time.perf_counter() - t0)
    kbps = round((total_bytes / 1024.0) / dl_sec, 1)
    return True, kbps, ttfb_ms, "ok"


def write_kv(payload: dict):
    url = f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/storage/kv/namespaces/{CF_KV_ID}/values/{KV_KEY}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {CF_API_TOKEN}",
            "Content-Type": "application/json",
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read().decode("utf-8"))
        if not res.get("success"):
            raise RuntimeError(f"KV write failed: {res}")
        logger.info("Successfully wrote %s to Cloudflare KV (%s)", KV_KEY, CF_KV_ID)


def main():
    workdir = tempfile.mkdtemp(prefix="warp_yt5_")
    proc = None
    try:
        mihomo_bin = ensure_mihomo(workdir)
        raw_proxies = fetch_raw_sub()

        awg_all = [p for p in raw_proxies if p.get("type") == "wireguard"]
        ovpn_all = [p for p in raw_proxies if p.get("type") == "openvpn"]
        # 住宅节点优先排前，保留最多 48 个去测
        ovpn_all.sort(key=lambda p: (0 if "住宅" in p.get("name", "") else 1, p.get("name", "")))
        ovpn_cands = ovpn_all[:48]
        awg_cands = pick_diverse_awg(awg_all, limit=16)

        if not awg_cands:
            raise RuntimeError("No AmneziaWG carrier nodes found in subscription")

        # 改写 OpenVPN dialer-proxy 为 WARP-载体
        for p in ovpn_cands:
            p["dialer-proxy"] = CARRIER_GROUP

        test_cfg = {
            "mixed-port": 17899,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "ipv6": False,
            "external-controller": "127.0.0.1:19099",
            "proxies": awg_cands + ovpn_cands,
            "proxy-groups": [
                {
                    "name": CARRIER_GROUP,
                    "type": "select",
                    "proxies": [p["name"] for p in awg_cands],
                },
                {
                    "name": "TEST-OUT",
                    "type": "select",
                    "proxies": [p["name"] for p in awg_cands] + [p["name"] for p in ovpn_cands],
                },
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

        # 1) 实测选出最快 4 个多样端口的 AmneziaWG 载体
        with ThreadPoolExecutor(max_workers=6) as ex:
            awg_delays = list(ex.map(lambda p: check_delay(p["name"], 4500), awg_cands))
        alive_awg = sorted([(n, ms) for n, ms in awg_delays if ms], key=lambda x: x[1])
        logger.info("Alive AmneziaWG carriers (%d/%d): %s", len(alive_awg), len(awg_cands), alive_awg[:8])
        if not alive_awg:
            raise RuntimeError("All AmneziaWG carrier nodes failed delay check")

        # 选出 4 个载体：优先 engage.cloudflareclient.com（国内稳定可达）+ 162.159/188.114，且覆盖不同端口
        awg_map = {p["name"]: p for p in awg_cands}
        def carrier_sort_key(item):
            n, ms = item
            srv = str(awg_map[n]["peers"][0].get("server", ""))
            tier = 0 if srv == "engage.cloudflareclient.com" else (1 if srv.startswith(("162.159.", "188.114.")) else 2)
            return (tier, ms)

        ranked_awg = sorted(alive_awg, key=carrier_sort_key)
        selected_carriers: list[dict] = []
        used_ports: set[int] = set()
        for n, _ in ranked_awg:
            port = int(awg_map[n]["peers"][0]["port"])
            if port not in used_ports:
                selected_carriers.append(awg_map[n])
                used_ports.add(port)
            if len(selected_carriers) >= 4:
                break
        for n, _ in ranked_awg:
            if len(selected_carriers) >= 4:
                break
            if awg_map[n] not in selected_carriers:
                selected_carriers.append(awg_map[n])

        # 把 TEST 载体切到实测最快的 AmneziaWG
        fastest_carrier_name = alive_awg[0][0]
        api_req(direct_opener, api_base, "PUT", f"/proxies/{urllib.parse.quote(CARRIER_GROUP, safe='')}", {"name": fastest_carrier_name})

        # 2) 并发筛选可用 OpenVPN 节点
        with ThreadPoolExecutor(max_workers=8) as ex:
            ovpn_delays = list(ex.map(lambda p: check_delay(p["name"], 6000), ovpn_cands))
        alive_ovpn = sorted(
            [(n, ms) for n, ms in ovpn_delays if ms],
            key=lambda x: (0 if "住宅" in x[0] else 1, x[1]),
        )
        logger.info("Alive OpenVPN landing candidates (%d/%d): %s", len(alive_ovpn), len(ovpn_cands), alive_ovpn[:15])

        # 3) 对前 14 个存活节点实测 YouTube 真实播放可用性 + 下载速度
        ovpn_map = {p["name"]: p for p in ovpn_cands}
        yt_passed: list[dict] = []
        for n, delay_ms in alive_ovpn[:14]:
            api_req(direct_opener, api_base, "PUT", "/proxies/TEST-OUT", {"name": n})
            ok, kbps, ttfb_ms, reason = measure_youtube_through_proxy(17899)
            logger.info("YT probe %-18s | delay=%4dms | ok=%-5s | kbps=%7.1f | ttfb=%4dms | %s", n, delay_ms, ok, kbps, ttfb_ms, reason)
            if ok:
                yt_passed.append({"name": n, "kbps": kbps, "ttfb_ms": ttfb_ms, "delay_ms": delay_ms, "is_home": "住宅" in n, "node": ovpn_map[n]})

        # 按真实 YouTube 下载速度从高到低取前 5（同等速度下住宅微幅加权 1.15 倍）
        yt_passed.sort(key=lambda x: x["kbps"] * (1.15 if x["is_home"] else 1.0), reverse=True)
        top5 = yt_passed[:5]

        # 若可播家宽节点不足 5 个，用直连 AmneziaWG 实测可用节点补足（避免空白或死链）
        selected_yt_nodes = [dict(item["node"]) for item in top5]
        summary = [
            {"name": item["name"], "kbps": item["kbps"], "ttfb_ms": item["ttfb_ms"], "delay_ms": item["delay_ms"]}
            for item in top5
        ]
        if len(selected_yt_nodes) < 5:
            logger.info("Only %d OpenVPN nodes passed YouTube check; padding with direct AmneziaWG fallback", len(selected_yt_nodes))
            for n, ms in alive_awg:
                if len(selected_yt_nodes) >= 5:
                    break
                clone = dict(awg_map[n])
                clone["name"] = f"WARP直连-{clone['name']}"
                selected_yt_nodes.append(clone)
                summary.append({"name": clone["name"], "kbps": 0.0, "ttfb_ms": ms, "delay_ms": ms})

        # 4) 生成供 dg.yaml sub-warp 使用的轻量纯 WireGuard + 前 5 节点 YAML 并做 -t 校验
        final_proxies = [dict(c) for c in selected_carriers] + selected_yt_nodes
        provider_yaml = yaml.safe_dump({"proxies": final_proxies}, allow_unicode=True, sort_keys=False, width=4096)

        # 验证最终 provider_yaml 可被 dg.yaml 结构完美加载
        prov_dir = os.path.join(workdir, "val_prov")
        os.makedirs(prov_dir, exist_ok=True)
        with open(os.path.join(prov_dir, "sub-warp.yaml"), "w", encoding="utf-8") as f:
            f.write(provider_yaml)
        val_cfg = {
            "mixed-port": 17900,
            "mode": "rule",
            "proxy-providers": {"sub-warp": {"type": "file", "path": "./sub-warp.yaml"}},
            "proxy-groups": [
                {"name": CARRIER_GROUP, "type": "url-test", "url": "https://www.gstatic.com/generate_204", "interval": 600, "use": ["sub-warp"], "filter": "(?i)AmneziaWG"},
                {"name": "YouTube-家宽优选", "type": "url-test", "url": "https://www.youtube.com/generate_204", "interval": 1200, "use": ["sub-warp"], "exclude-filter": "(?i)^AmneziaWG-"},
            ],
            "rules": ["MATCH,YouTube-家宽优选"],
        }
        val_path = os.path.join(prov_dir, "val.yaml")
        with open(val_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(val_cfg, f, allow_unicode=True, sort_keys=False, width=4096)
        vres = subprocess.run([mihomo_bin, "-t", "-d", prov_dir, "-f", val_path], capture_output=True, text=True)
        if vres.returncode != 0:
            raise RuntimeError(f"Final provider validation failed: {vres.stdout}\n{vres.stderr}")

        kv_payload = {
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "carrier_count": len(selected_carriers),
            "yt5_count": len(selected_yt_nodes),
            "summary": summary,
            "yaml": provider_yaml,
        }
        write_kv(kv_payload)
        logger.info("Done! Top 5 summary: %s", json.dumps(summary, ensure_ascii=False))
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
