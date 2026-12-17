#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
美国出口（高速 SOCKS5 为主 + VPN Gate SSTP 住宅兜底）自动筛选、HTTPS 443 校验、测速并写入 ADD.txt 的监控脚本。

环境变量配置（敏感凭据均通过环境变量 / GitHub Secrets 注入，不硬编码）：
  CF_GATE_WORKER_BASE     gate-sub 订阅面板根 URL（如 https://sub2.example.com）
  CF_GATE_ADMIN_PASS      gate-sub 管理密码（用于 /login 与 /admin/ADD.txt）
  CF_GATE_ADMIN_FIELD     登录表单字段名（默认与 CF_GATE_ADMIN_PASS 相同）
  CF_GATE_UUID            VLESS UUID（用于 /video/ 链式载荷 XOR 编码）
  CF_GATE_CHECK_ENDPOINT  check worker 检测接口（或通过 CF_GATE_CHECK_DOMAIN 自动拼接）
  CF_GATE_CHECK_DOMAIN    check worker 域名（如 check.example.com，兼容已有 DOMAIN secret）
  CF_GATE_ENTRY_HOSTS     逗号分隔的 CF 入口域名列表（须与 KV config.json HOSTS 一致）
  CF_GATE_STATE_FILE      可选，状态文件保存路径
  CF_GATE_ADD_FILE        可选，生成的 ADD.txt 保存路径
"""
import argparse
import base64
import concurrent.futures as cf
import json
import logging
import os
import re
import ssl
import struct
import sys
import time
import uuid as uuidlib
from typing import Any

import requests
import websocket

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.getenv("CF_GATE_STATE_FILE") or os.path.join(BASE_DIR, "us_exits_state.json")
ADD_FILE = os.getenv("CF_GATE_ADD_FILE") or os.path.join(BASE_DIR, "ADD.txt")

ADMIN_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
UA_WS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"

SOCKS5_PROXIFLY_US = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/US/data.txt"
SOCKS5_PROXYSCRAPE_US = (
    "https://api.proxyscrape.com/v2/?request=displayproxies"
    "&protocol=socks5&timeout=5000&country=US&ssl=all&anonymity=all"
)
SOCKS5_GEONODE_US = (
    "https://proxylist.geonode.com/api/proxy-list"
    "?limit=100&page=1&sort_by=lastChecked&sort_type=desc&country=US&protocols=socks5"
)
SOCKS5_EXTRA_GLOBAL = [
    ("vakhov", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt", 30),
    ("monosans", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", 50),
    ("murong", "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5_checked.txt", 30),
]

VPNGATE_SOURCES = [
    "http://www.vpngate.net/api/iphone/",
    "https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
]

# NOTE: 端口 4145 实测大概率劫持/阻断 443 TLS，直接跳过以节省探测配额
SKIP_SOCKS_PORTS = {4145}
MAX_SOCKS_CANDIDATES = 420
MAX_TLS_CANDIDATES = 55
MAX_SPEED_CANDIDATES = 18

MAX_EXITS = 5              # 横向扩容到 5 个出口以分散负载
LINES_PER_EXIT = 3         # 每个出口 3 条 CF 入口线
MIN_SOCKS_RATE = 0.25      # 高速 SOCKS5 最低有效速度 MB/s
MIN_SSTP_RATE = 0.08       # SSTP 兜底首选最低速度 MB/s（无达标时再降级到 0.02）
FRESH_SOCKS_SECONDS = 3 * 3600
FRESH_SSTP_SECONDS = 6 * 3600
SPEED_SECONDS = 10
SPEED_BYTES = 10_000_000

# 常见美国住宅/宽带/本地运营商关键字，用于在同等级速度下优先挑选住宅出口
RESIDENTIAL_ASN_KEYWORDS = (
    "cox", "comcast", "charter", "spectrum", "verizon", "at&t", "att ",
    "frontier", "centurylink", "lumen", "mediacom", "windstream", "altice",
    "optimum", "cablevision", "cincinnati bell", "aureon", "vexus", "alyrica",
    "carolinaconnect", "earthlink", "sonic", "ziply", "metronet", "t-mobile",
    "starlink", "wow!", "rcn", "astound", "gainesville regional",
)

SESSION = requests.Session()
SESSION.trust_env = False  # 直连不走系统代理

logger = logging.getLogger("us_exit_monitor")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s", datefmt="%H:%M:%S"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


def load_runtime_config(require_push: bool = False) -> dict[str, Any]:
    """从环境变量读取运行配置，缺失必填项时明确报错退出。"""
    worker_base = (os.getenv("CF_GATE_WORKER_BASE") or "").strip().rstrip("/")
    uid = (os.getenv("CF_GATE_UUID") or "").strip()
    admin_pass = os.getenv("CF_GATE_ADMIN_PASS") or ""
    admin_field = (os.getenv("CF_GATE_ADMIN_FIELD") or "password").strip()

    check_endpoint = (os.getenv("CF_GATE_CHECK_ENDPOINT") or "").strip()
    if not check_endpoint:
        check_domain = (os.getenv("CF_GATE_CHECK_DOMAIN") or os.getenv("DOMAIN") or "").strip()
        if check_domain:
            if check_domain.startswith(("http://", "https://")):
                check_endpoint = check_domain.rstrip("/") + "/check"
            else:
                check_endpoint = f"https://{check_domain}/check"

    entry_raw = (os.getenv("CF_GATE_ENTRY_HOSTS") or "").strip()
    entry_hosts = [h.strip() for h in entry_raw.split(",") if h.strip()]
    if not entry_hosts and worker_base:
        host_only = re.sub(r"^https?://", "", worker_base).split("/")[0].split(":")[0]
        if host_only:
            entry_hosts = [host_only]

    missing: list[str] = []
    if not worker_base:
        missing.append("CF_GATE_WORKER_BASE")
    if not uid:
        missing.append("CF_GATE_UUID")
    if not check_endpoint:
        missing.append("CF_GATE_CHECK_ENDPOINT or CF_GATE_CHECK_DOMAIN")
    if not entry_hosts:
        missing.append("CF_GATE_ENTRY_HOSTS")
    if require_push and not admin_pass:
        missing.append("CF_GATE_ADMIN_PASS")

    if missing:
        raise RuntimeError("缺少必要环境变量: " + ", ".join(missing))

    return {
        "worker_base": worker_base,
        "uid": uid,
        "admin_pass": admin_pass,
        "admin_field": admin_field,
        "check_endpoint": check_endpoint,
        "entry_hosts": entry_hosts,
    }


def now_ts() -> float:
    """返回当前 UTC 时间戳。"""
    return time.time()


def is_residential_asn(asn_org: str | None) -> bool:
    """判断 ASN 名称是否属于美国住宅/宽带运营商。"""
    low = (asn_org or "").lower()
    return any(kw in low for kw in RESIDENTIAL_ASN_KEYWORDS)


def ip_subnet_24(ip_str: str | None) -> str:
    """提取 IPv4 /24 或 IPv6 /48 前缀用于出口分散去重。"""
    if not ip_str:
        return ""
    if ":" in ip_str:
        return ":".join(ip_str.split(":")[:3])
    parts = ip_str.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip_str


# ---------------- 1. 候选源抓取与解析 ----------------
def fetch_us_socks5_candidates() -> list[dict[str, Any]]:
    """抓取美国 SOCKS5 公开代理列表。"""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    def add(host: str, port: int) -> None:
        if port in SKIP_SOCKS_PORTS or port <= 0 or port > 65535:
            return
        k = (host, port)
        if k not in seen:
            seen.add(k)
            out.append({"proto": "socks5", "host": host, "port": port})

    # 1) proxifly 美国列表（按活跃度排序，取前 180 条平衡速度与 CF 配额）
    try:
        r = SESSION.get(SOCKS5_PROXIFLY_US, timeout=15)
        if r.status_code == 200:
            cnt = 0
            for line in r.text.splitlines():
                m = re.match(r"^socks5://([^:/\s]+):(\d+)$", line.strip(), re.I)
                if m:
                    port = int(m.group(2))
                    if port not in SKIP_SOCKS_PORTS:
                        add(m.group(1), port)
                        cnt += 1
                        if cnt >= 180:
                            break
            logger.info("[source] proxifly US-SOCKS5=%d", cnt)
    except Exception as e:
        logger.warning("[source] proxifly err: %r", e)

    # 2) proxyscrape 美国 SOCKS5（限额 90）
    try:
        r = SESSION.get(SOCKS5_PROXYSCRAPE_US, timeout=15)
        if r.status_code == 200:
            cnt = 0
            for line in r.text.splitlines():
                s = line.strip()
                if re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", s):
                    h, p = s.split(":")
                    add(h, int(p))
                    cnt += 1
                    if cnt >= 90:
                        break
            logger.info("[source] proxyscrape US-SOCKS5=%d", cnt)
    except Exception as e:
        logger.warning("[source] proxyscrape err: %r", e)

    # 3) geonode 美国 SOCKS5
    try:
        r = SESSION.get(SOCKS5_GEONODE_US, timeout=15)
        if r.status_code == 200:
            data = r.json().get("data", [])
            for item in data:
                add(str(item["ip"]).strip(), int(item["port"]))
            logger.info("[source] geonode US-SOCKS5=%d", len(data))
    except Exception as e:
        logger.warning("[source] geonode err: %r", e)

    # 4) 额外高频源（check worker 会按归属地过滤非美国节点）
    for name, url, limit in SOCKS5_EXTRA_GLOBAL:
        try:
            r = SESSION.get(url, timeout=15)
            if r.status_code == 200:
                cnt = 0
                for line in r.text.splitlines():
                    s = line.strip()
                    if re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", s):
                        h, p = s.split(":")
                        add(h, int(p))
                        cnt += 1
                        if cnt >= limit:
                            break
                logger.info("[source] %s SOCKS5=%d", name, cnt)
        except Exception as e:
            logger.warning("[source] %s err: %r", name, e)

    return out[:MAX_SOCKS_CANDIDATES]


def parse_vpngate_csv(text: str) -> list[dict[str, str]]:
    """解析 VPN Gate CSV 文本。"""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    hidx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            hidx = i
            break
    if hidx is None:
        return []
    header = [h.strip().lstrip("*").lower() for h in lines[hidx].lstrip("#").split(",")]
    col = {n: i for i, n in enumerate(header)}
    rows = []
    for line in lines[hidx + 1:]:
        if line.startswith("*") or line.startswith("#"):
            continue
        parts = line.split(",")
        if len(parts) < len(header):
            continue
        row = {name: parts[idx].strip() for name, idx in col.items()}
        if "configdata" not in row:
            for k, v in row.items():
                if "configdata" in k:
                    row["configdata"] = v
                    break
        rows.append(row)
    return rows


def fetch_us_sstp_candidates() -> list[dict[str, Any]]:
    """抓取 VPN Gate 美国 SSTP 候选（用于住宅兜底）。"""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for url in VPNGATE_SOURCES:
        try:
            r = SESSION.get(url, timeout=20)
            if r.status_code != 200:
                continue
            rows = parse_vpngate_csv(r.text)
            got = 0
            for row in rows:
                if (row.get("countryshort") or "").upper() != "US":
                    continue
                cfg_b64 = row.get("configdata") or row.get("config_b64") or ""
                if not cfg_b64:
                    continue
                try:
                    cfg = base64.b64decode(cfg_b64, validate=False).decode("utf-8", "replace")
                except Exception:
                    continue
                if not re.search(r"^\s*proto\s+tcp", cfg, re.M | re.I):
                    continue
                m = re.search(r"^\s*remote\s+(\S+)\s+(\d+)", cfg, re.M | re.I)
                if not m:
                    continue
                host = (row.get("hostname") or row.get("host") or "").strip().lower()
                if not host:
                    continue
                if "." not in host:
                    host = host + ".opengw.net"
                port = int(m.group(2))
                if (host, port) not in seen:
                    seen.add((host, port))
                    out.append({"proto": "sstp", "host": host, "port": port})
                    got += 1
            logger.info("[source] %s rows=%d US-SSTP=%d", url.split("/")[2], len(rows), got)
        except Exception as e:
            logger.warning("[source] vpngate err %s: %r", url, e)
    return out


# ---------------- 2. check worker 探测 ----------------
def check_proxy(check_endpoint: str, proto: str, host: str, port: int) -> dict[str, Any]:
    """通过 check worker 探测单个代理是否可用且出口位于美国。"""
    param = f"vpn:vpn@{host}:{port}" if proto == "sstp" else f"{host}:{port}"
    attempts = 2 if proto == "sstp" else 1
    timeout_sec = 40 if proto == "sstp" else 12
    last = None
    for _ in range(attempts):
        try:
            r = SESSION.get(f"{check_endpoint}?{proto}={param}", timeout=timeout_sec)
            if r.status_code == 200:
                d = r.json()
                if d.get("success"):
                    ex = d.get("exit") or {}
                    country = ex.get("country") or ""
                    if country not in ("US", "United States"):
                        return {"ok": False, "err": f"non-US:{country}"}
                    return {
                        "ok": True,
                        "rt": d.get("responseTime") or 9999,
                        "exit_ip": ex.get("ip"),
                        "city": ex.get("city"),
                        "region": ex.get("region"),
                        "asn": (ex.get("asn") or {}).get("org") or "",
                    }
                return {"ok": False, "rt": d.get("responseTime"), "err": d.get("error")}
            last = f"HTTP {r.status_code}"
            if r.status_code == 429:
                time.sleep(1.5)
                continue
        except Exception as e:
            last = repr(e)[:100]
        time.sleep(0.5)
    return {"ok": False, "err": last}


# ---------------- 3. 链式隧道 E2E HTTPS 校验 & 吞吐实测 ----------------
def enc_chain(uid: str, proto: str, host: str, port: int) -> str:
    """按 gate-sub 约定对链式代理参数做 XOR + Base64 编码。"""
    if proto == "sstp":
        obj = {"type": "sstp", "username": "vpn", "password": "vpn", "hostname": host, "port": port}
    else:
        obj = {"type": proto, "hostname": host, "port": port}
    data = json.dumps(obj, separators=(",", ":")).encode()
    key = uid.encode()
    return base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(data))).decode()


def vless_req(uid: str, host: str, port: int, payload: bytes) -> bytes:
    """构造 VLESS 请求首帧。"""
    return (
        b"\x00"
        + uuidlib.UUID(uid).bytes
        + b"\x00\x01"
        + struct.pack(">H", port)
        + b"\x02"
        + bytes([len(host)])
        + host.encode()
        + payload
    )


def verify_e2e_https(uid: str, entry: str, proto: str, host: str, port: int) -> dict[str, Any]:
    """通过 gate-sub 链式隧道向 www.gstatic.com:443 发起真实 TLS + /generate_204 校验。"""
    path = "/video/" + enc_chain(uid, proto, host, port)
    t0 = time.time()
    ws = None
    try:
        ws = websocket.create_connection(
            f"wss://{entry}:443{path}",
            timeout=10,
            header=[f"Host: {entry}", f"User-Agent: {UA_WS}"],
            sslopt={"server_hostname": entry},
            suppress_origin=True,
        )
        ctx = ssl.create_default_context()
        in_bio, out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
        sslobj = ctx.wrap_bio(in_bio, out_bio, server_hostname="www.gstatic.com")
        first_send = True
        first_recv = True

        def flush_out() -> None:
            nonlocal first_send
            data = out_bio.read()
            if data:
                ws.send_binary(vless_req(uid, "www.gstatic.com", 443, data) if first_send else data)
                first_send = False

        def recv_vless() -> bytes:
            nonlocal first_recv
            chunk = ws.recv()
            if not chunk:
                return b""
            if isinstance(chunk, str):
                chunk = chunk.encode()
            if first_recv:
                first_recv = False
                # 剥离 VLESS 响应头（1B version + 1B addons_len）
                if len(chunk) >= 2:
                    chunk = chunk[2 + chunk[1]:]
            return chunk

        ws.settimeout(8)
        while True:
            try:
                sslobj.do_handshake()
                flush_out()
                break
            except ssl.SSLWantReadError:
                flush_out()
                chunk = recv_vless()
                if not chunk:
                    return {"ok": False, "err": "tls_eof"}
                in_bio.write(chunk)

        sslobj.write(b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
        flush_out()
        resp = b""
        while True:
            try:
                chunk = sslobj.read(4096)
                if not chunk:
                    break
                resp += chunk
                if b"204" in resp:
                    break
            except ssl.SSLWantReadError:
                raw = recv_vless()
                if not raw:
                    break
                in_bio.write(raw)
            except ssl.SSLEOFError:
                break

        dt_ms = round((time.time() - t0) * 1000)
        return {"ok": b"204" in resp, "https_ms": dt_ms, "err": None if b"204" in resp else "no_204"}
    except Exception as e:
        return {"ok": False, "err": repr(e)[:70]}
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass


def speed_test(
    uid: str, entry: str, proto: str, host: str, port: int, maxtime: int = SPEED_SECONDS
) -> dict[str, Any]:
    """通过 gate-sub 链式隧道实测 speed.cloudflare.com 下载吞吐。"""
    path = "/video/" + enc_chain(uid, proto, host, port)
    target_host, target_port, target_path = "speed.cloudflare.com", 80, f"/__down?bytes={SPEED_BYTES}"
    http_req = (
        f"GET {target_path} HTTP/1.1\r\nHost: {target_host}\r\nUser-Agent: curl/8.0\r\n"
        f"Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()
    t0 = time.time()
    ws = websocket.create_connection(
        f"wss://{entry}:443{path}",
        timeout=15,
        header=[f"Host: {entry}", f"User-Agent: {UA_WS}"],
        sslopt={"server_hostname": entry},
        enable_multithread=True,
        suppress_origin=True,
        max_size=None,
    )
    try:
        ws.send_binary(vless_req(uid, target_host, target_port, http_req))
        buf = b""
        hdr_end = -1
        ttfb = None
        status = None
        while time.time() - t0 < maxtime:
            try:
                d = ws.recv()
            except Exception as e:
                if ttfb is None:
                    return {"ok": False, "err": "recv:" + repr(e)[:60]}
                break
            if not d:
                break
            if isinstance(d, str):
                d = d.encode()
            now = time.time()
            if ttfb is None and d:
                ttfb = now - t0
                ws.settimeout(3)  # 首字到达后 3 秒无数据即结束采样
            buf += d
            if hdr_end < 0:
                idx = buf.find(b"\r\n\r\n")
                if idx >= 0:
                    hdr_end = idx + 4
                    status = buf[:idx].split(b"\r\n")[0].decode("latin1", "replace")
            bodylen = len(buf) - hdr_end if hdr_end >= 0 else 0
            if bodylen >= SPEED_BYTES:
                break
    finally:
        try:
            ws.close()
        except Exception:
            pass
    dt = max(time.time() - t0, 0.001)
    body = max(len(buf) - hdr_end, 0) if hdr_end >= 0 else 0
    if not status or "200" not in status:
        return {"ok": False, "err": f"status={status}", "ttfb": ttfb}
    data_time = max(dt - (ttfb or 0), 0.3)
    return {
        "ok": True,
        "status": status,
        "ttfb": round(ttfb or 0, 2),
        "bytes": body,
        "seconds": round(dt, 2),
        "rate": round(body / data_time / 1e6, 4),
        "rate_total": round(body / dt / 1e6, 4),
    }


# ---------------- 4. 状态管理、综合评分与 ADD.txt ----------------
def load_state() -> dict[str, dict[str, Any]]:
    """读取并规范化历史状态（兼容旧版无 proto 前缀的 SSTP 键）。"""
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception:
        return {}
    normalized: dict[str, dict[str, Any]] = {}
    for key, val in raw.items():
        if "://" in key:
            normalized[key] = val
        else:
            val.setdefault("proto", "sstp")
            normalized[f"sstp://{key}"] = val
    return normalized


def save_state(state: dict[str, dict[str, Any]], ts: float) -> None:
    """清理过期陈旧记录后写入状态文件。"""
    cleaned: dict[str, dict[str, Any]] = {}
    for key, v in state.items():
        proto = v.get("proto", "sstp")
        age = ts - v.get("checked_at", 0)
        if proto == "socks5" and not v.get("last_ok") and age > 86400:
            continue
        if age > 14 * 86400:
            continue
        cleaned[key] = v
    parent = os.path.dirname(STATE_FILE)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(cleaned, f, ensure_ascii=False, indent=2)


def exit_score(v: dict[str, Any]) -> float:
    """计算出口综合质量分：兼顾含首字总均速、HTTPS 延迟与住宅 ISP 优先。"""
    rate_total = float(v.get("rate_total") or v.get("rate") or 0.0)
    https_ms = float(v.get("https_ms") or (v.get("ttfb") or 3.0) * 1000.0)
    res_bonus = 1.35 if v.get("residential") else 1.0
    return rate_total * res_bonus - 0.06 * (https_ms / 1000.0)


def select_diverse_top(
    pool: list[tuple[float, str, dict[str, Any]]], limit: int
) -> list[tuple[float, str, dict[str, Any]]]:
    """按综合分降序挑选出口，优先保证 /24 网段分散。"""
    pool.sort(key=lambda x: -x[0])
    chosen: list[tuple[float, str, dict[str, Any]]] = []
    used_keys: set[str] = set()
    used_subnets: set[str] = set()

    for item in pool:
        _, key, v = item
        subnet = ip_subnet_24(v.get("exit_ip"))
        if subnet and subnet in used_subnets:
            continue
        chosen.append(item)
        used_keys.add(key)
        if subnet:
            used_subnets.add(subnet)
        if len(chosen) >= limit:
            return chosen

    for item in pool:
        if item[1] in used_keys:
            continue
        chosen.append(item)
        if len(chosen) >= limit:
            break
    return chosen


def build_add_txt(
    state: dict[str, dict[str, Any]], ts: float, entry_hosts: list[str]
) -> tuple[str, list[tuple[float, str, dict[str, Any]]]]:
    """生成 ADD.txt：优先使用高速且通过 443 TLS 验证的 SOCKS5，不足时用 SSTP 住宅节点补齐。"""
    socks_pool: list[tuple[float, str, dict[str, Any]]] = []
    sstp_pool: list[tuple[float, str, dict[str, Any]]] = []
    sstp_fallback_pool: list[tuple[float, str, dict[str, Any]]] = []

    for key, v in state.items():
        if not v.get("last_ok"):
            continue
        proto = v.get("proto", "sstp")
        age = ts - v.get("checked_at", 0)
        rate = float(v.get("rate") or 0.0)
        if proto == "socks5":
            if age > FRESH_SOCKS_SECONDS or not v.get("https_ok"):
                continue
            if rate < MIN_SOCKS_RATE:
                continue
            socks_pool.append((exit_score(v), key, v))
        else:
            if age > FRESH_SSTP_SECONDS:
                continue
            if rate >= MIN_SSTP_RATE:
                sstp_pool.append((exit_score(v), key, v))
            elif rate >= 0.02:
                sstp_fallback_pool.append((exit_score(v), key, v))

    selected = select_diverse_top(socks_pool, MAX_EXITS)
    if len(selected) < MAX_EXITS:
        need = MAX_EXITS - len(selected)
        selected.extend(select_diverse_top(sstp_pool, need))
        if len(selected) < 2 and sstp_fallback_pool:
            selected.extend(select_diverse_top(sstp_fallback_pool, 2 - len(selected)))

    lines: list[str] = []
    for idx, (_, _, v) in enumerate(selected, 1):
        proto = v.get("proto", "sstp")
        host, port = v["host"], int(v["port"])
        tag = "住宅" if (proto == "sstp" or v.get("residential")) else "高速"
        cred = "vpn:vpn@" if proto == "sstp" else ""
        for li, entry in enumerate(entry_hosts[:LINES_PER_EXIT], 1):
            name = f"美国-{tag}-{idx:02d}-线{li}"
            lines.append(f"{entry}:443#{name}${proto}://{cred}{host}:{port}")

    return ("\n".join(lines) + "\n") if lines else "", selected


def admin_login(worker_base: str, admin_field: str, admin_pass: str) -> requests.Session:
    """登录 gate-sub 管理后台并返回已鉴权 Session。"""
    s = requests.Session()
    s.trust_env = False
    headers = {"User-Agent": ADMIN_UA}
    s.get(f"{worker_base}/login", headers=headers, timeout=30)
    r = s.post(
        f"{worker_base}/login",
        data={admin_field: admin_pass},
        headers=headers,
        timeout=30,
        allow_redirects=False,
    )
    ok = False
    try:
        ok = r.status_code == 200 and r.json().get("success") is True
    except Exception:
        pass
    if not ok:
        ok = "auth=" in (r.headers.get("set-cookie") or "")
    if not ok:
        raise RuntimeError(f"admin login failed: {r.status_code}")
    return s


def admin_push_if_changed(
    cfg: dict[str, Any], content: str, force: bool = False
) -> tuple[bool, str]:
    """带 cookie 读回对比线上 ADD.txt，仅在变化或 force=True 时写入并校验。"""
    worker_base = cfg["worker_base"]
    s = admin_login(worker_base, cfg["admin_field"], cfg["admin_pass"])
    headers = {"User-Agent": ADMIN_UA}
    old_res = s.get(f"{worker_base}/admin/ADD.txt", headers=headers, timeout=30)
    old_text = old_res.text if old_res.status_code == 200 else None
    if old_text is not None and old_text.strip() == content.strip() and not force:
        return False, old_text

    r = s.post(
        f"{worker_base}/admin/ADD.txt",
        data=content.encode("utf-8"),
        headers={**headers, "Content-Type": "text/plain;charset=utf-8"},
        timeout=30,
    )
    if r.status_code != 200:
        raise RuntimeError(f"POST ADD.txt failed: {r.status_code} {r.text[:160]}")
    back = s.get(f"{worker_base}/admin/ADD.txt", headers=headers, timeout=30)
    return True, back.text


# ---------------- 5. 主流程 ----------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true", help="更新 worker 的 ADD.txt")
    ap.add_argument("--force", action="store_true", help="内容未变也写入")
    ap.add_argument("--skip-speed", action="store_true", help="只检查可用性, 不做吞吐测试")
    args = ap.parse_args()

    cfg = load_runtime_config(require_push=args.push)
    uid = cfg["uid"]
    entry_hosts = cfg["entry_hosts"]
    primary_entry = entry_hosts[0]
    check_endpoint = cfg["check_endpoint"]

    ts = now_ts()
    state = load_state()

    socks_cands = fetch_us_socks5_candidates()
    sstp_cands = fetch_us_sstp_candidates()

    cands: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int]] = set()

    for _, v in state.items():
        proto = v.get("proto", "sstp")
        host, port = v.get("host"), v.get("port")
        if not host or not port:
            continue
        age = ts - v.get("checked_at", 0)
        if proto == "socks5":
            if not v.get("https_ok") or age > 3 * 86400:
                continue
        elif age > 14 * 86400:
            continue
        k = (proto, host, int(port))
        if k not in seen_keys:
            seen_keys.add(k)
            cands.append({"proto": proto, "host": host, "port": int(port)})

    for c in socks_cands + sstp_cands:
        k = (c["proto"], c["host"], int(c["port"]))
        if k not in seen_keys:
            seen_keys.add(k)
            cands.append(c)

    logger.info("候选总计: %d (含历史活跃 + 本轮抓取)", len(cands))
    if not cands:
        logger.warning("无候选节点，保留现有状态")
    else:
        def chk_job(c: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
            return c, check_proxy(check_endpoint, c["proto"], c["host"], c["port"])

        ok_cands: list[tuple[dict[str, Any], dict[str, Any]]] = []
        with cf.ThreadPoolExecutor(max_workers=30) as ex:
            for c, chk in ex.map(chk_job, cands):
                key = f"{c['proto']}://{c['host']}:{c['port']}"
                v = state.get(key, {})
                prev_https_ok = bool(v.get("https_ok"))
                v.update({
                    "proto": c["proto"],
                    "host": c["host"],
                    "port": int(c["port"]),
                    "checked_at": ts,
                    "last_ok": bool(chk.get("ok")),
                })
                if chk.get("ok"):
                    res_flag = is_residential_asn(chk.get("asn"))
                    v.update({
                        "exit_ip": chk.get("exit_ip"),
                        "city": chk.get("city"),
                        "region": chk.get("region"),
                        "asn": chk.get("asn"),
                        "residential": res_flag,
                        "check_rt": chk.get("rt"),
                        "was_https_ok": prev_https_ok,
                    })
                    ok_cands.append((c, chk))
                    logger.info(
                        "[check] OK  %s exit=%s %s | %s rt=%sms",
                        key, chk.get("exit_ip"), chk.get("city"), chk.get("asn"), chk.get("rt"),
                    )
                else:
                    v["check_err"] = chk.get("err")
                    v["https_ok"] = False
                state[key] = v

        ok_cands.sort(
            key=lambda x: (
                0 if x[0]["proto"] == "socks5" else 1,
                0 if state.get(f"{x[0]['proto']}://{x[0]['host']}:{x[0]['port']}", {}).get("was_https_ok") else 1,
                (x[1].get("rt") or 9999) * (0.8 if is_residential_asn(x[1].get("asn")) else 1.0),
            )
        )
        socks_to_tls: list[tuple[dict[str, Any], dict[str, Any]]] = []
        asn_counts: dict[str, int] = {}
        for item in ok_cands:
            c, chk = item
            if c["proto"] != "socks5":
                continue
            key = f"{c['proto']}://{c['host']}:{c['port']}"
            was_ok = state.get(key, {}).get("was_https_ok")
            if not was_ok and (chk.get("rt") or 9999) > 4500:
                continue
            asn_key = (chk.get("asn") or "unknown").lower()
            if not was_ok and asn_counts.get(asn_key, 0) >= 3:
                continue
            asn_counts[asn_key] = asn_counts.get(asn_key, 0) + 1
            socks_to_tls.append(item)
            if len(socks_to_tls) >= MAX_TLS_CANDIDATES:
                break
        sstp_ok = [x for x in ok_cands if x[0]["proto"] == "sstp"]

        tls_passed: list[dict[str, Any]] = []
        if socks_to_tls:
            def tls_job(item: tuple[dict[str, Any], dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
                c, _ = item
                return c, verify_e2e_https(uid, primary_entry, c["proto"], c["host"], c["port"])

            with cf.ThreadPoolExecutor(max_workers=12) as ex:
                for c, tls_res in ex.map(tls_job, socks_to_tls):
                    key = f"{c['proto']}://{c['host']}:{c['port']}"
                    v = state[key]
                    v["https_ok"] = bool(tls_res.get("ok"))
                    if tls_res.get("ok"):
                        v["https_ms"] = tls_res.get("https_ms")
                        tls_passed.append(c)
                        logger.info("[https] OK  %s 204=%sms", key, tls_res.get("https_ms"))
                    else:
                        v["https_err"] = tls_res.get("err")
                        logger.info("[https] BAD %s err=%s", key, tls_res.get("err"))

        speed_queue = sorted(
            tls_passed,
            key=lambda c: (
                0 if state[f"{c['proto']}://{c['host']}:{c['port']}"].get("residential") else 1,
                state[f"{c['proto']}://{c['host']}:{c['port']}"].get("https_ms") or 99999,
            ),
        )[:MAX_SPEED_CANDIDATES]

        def run_speed_batch(items: list[dict[str, Any]]) -> int:
            ok_cnt = 0
            for c in items:
                key = f"{c['proto']}://{c['host']}:{c['port']}"
                v = state[key]
                sp: dict[str, Any] = {"ok": False, "err": "not run"}
                for attempt in range(2):
                    try:
                        sp = speed_test(uid, primary_entry, c["proto"], c["host"], c["port"])
                    except Exception as e:
                        sp = {"ok": False, "err": repr(e)[:100]}
                    if sp.get("ok"):
                        break
                    logger.info("[speed] %s 第%d次失败: %s", key, attempt + 1, sp.get("err"))
                if sp.get("ok"):
                    v.update({
                        "rate": sp["rate"],
                        "rate_total": sp["rate_total"],
                        "ttfb": sp["ttfb"],
                        "speed_bytes": sp["bytes"],
                        "speed_at": ts,
                    })
                    if (
                        (c["proto"] == "socks5" and sp["rate"] >= MIN_SOCKS_RATE)
                        or (c["proto"] == "sstp" and sp["rate"] >= 0.02)
                    ):
                        ok_cnt += 1
                    logger.info(
                        "[speed] %s -> %s MB/s (总均速 %s MB/s, 首字 %ss, %sB)",
                        key, sp["rate"], sp["rate_total"], sp["ttfb"], sp["bytes"],
                    )
                else:
                    v["speed_err"] = sp.get("err")
                    logger.info("[speed] %s 测速失败: %s", key, sp.get("err"))
            return ok_cnt

        if not args.skip_speed:
            socks_passed_cnt = run_speed_batch(speed_queue)
            if socks_passed_cnt < MAX_EXITS and sstp_ok:
                need_sstp = MAX_EXITS - socks_passed_cnt + 1
                run_speed_batch([c for c, _ in sstp_ok[:need_sstp]])

    save_state(state, ts)
    content, top = build_add_txt(state, ts, entry_hosts)
    logger.info("当前入选出口:")
    for score, key, v in top:
        logger.info(
            "   %s exit=%s %s | %s rate=%s total=%s https=%sms score=%.3f",
            key, v.get("exit_ip"), v.get("city"), v.get("asn"),
            v.get("rate"), v.get("rate_total"), v.get("https_ms"), score,
        )
    logger.info("生成 ADD.txt:\n%s", content or "(空)")
    add_parent = os.path.dirname(ADD_FILE)
    if add_parent:
        os.makedirs(add_parent, exist_ok=True)
    with open(ADD_FILE, "w", encoding="utf-8") as f:
        f.write(content)

    if args.push:
        if not content.strip():
            logger.warning("没有可用出口, 不覆盖线上 ADD.txt")
            return 2
        pushed, back = admin_push_if_changed(cfg, content, force=args.force)
        if pushed:
            logger.info("已写入 ADD.txt, 回读 %d 字节: %s", len(back), back[:140].replace("\n", " | "))
        else:
            logger.info("ADD.txt 无变化, 跳过写入")
    return 0


if __name__ == "__main__":
    sys.exit(main())
