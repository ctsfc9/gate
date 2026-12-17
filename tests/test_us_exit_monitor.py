"""us_exit_monitor 核心逻辑单元测试。"""
import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import us_exit_monitor as m  # noqa: E402


def test_load_runtime_config_missing(monkeypatch):
    """缺少环境变量时应抛出明确的 RuntimeError。"""
    for key in (
        "CF_GATE_WORKER_BASE",
        "CF_GATE_UUID",
        "CF_GATE_ADMIN_PASS",
        "CF_GATE_CHECK_ENDPOINT",
        "CF_GATE_CHECK_DOMAIN",
        "DOMAIN",
        "CF_GATE_ENTRY_HOSTS",
    ):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(RuntimeError, match="CF_GATE_WORKER_BASE"):
        m.load_runtime_config(require_push=True)


def test_load_runtime_config_from_env(monkeypatch):
    """支持通过环境变量和 DOMAIN 自动组装配置。"""
    monkeypatch.setenv("CF_GATE_WORKER_BASE", "https://sub.example.com/")
    monkeypatch.setenv("CF_GATE_UUID", "11111111-1111-1111-1111-111111111111")
    monkeypatch.setenv("CF_GATE_ADMIN_PASS", "secret-pass")
    monkeypatch.setenv("DOMAIN", "check.example.com")
    monkeypatch.setenv("CF_GATE_ENTRY_HOSTS", "a.example.com, b.example.com")

    cfg = m.load_runtime_config(require_push=True)
    assert cfg["worker_base"] == "https://sub.example.com"
    assert cfg["check_endpoint"] == "https://check.example.com/check"
    assert cfg["entry_hosts"] == ["a.example.com", "b.example.com"]
    assert cfg["admin_field"] == "secret-pass"


def test_enc_chain_xor_roundtrip():
    """验证 /video/ 载荷与 UUID 循环异或后可正确解码还原。"""
    uid = "6cc4319f-0f59-4b4a-8ebb-2acb316df466"
    b64 = m.enc_chain(uid, "socks5", "1.2.3.4", 1080)
    raw = base64.b64decode(b64)
    key = uid.encode()
    decoded = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).decode()
    assert json.loads(decoded) == {"type": "socks5", "hostname": "1.2.3.4", "port": 1080}


def test_build_add_txt_diversity_and_fallback():
    """验证 /24 网段分散挑选以及高速 SOCKS5 + SSTP 兜底拼接。"""
    ts = 1_000_000.0
    state = {
        "socks5://10.0.1.1:1080": {
            "proto": "socks5", "host": "10.0.1.1", "port": 1080,
            "checked_at": ts - 10, "last_ok": True, "https_ok": True,
            "https_ms": 1500, "rate": 2.5, "rate_total": 1.8,
            "exit_ip": "10.0.1.1", "residential": False,
        },
        "socks5://10.0.1.2:1080": {
            "proto": "socks5", "host": "10.0.1.2", "port": 1080,
            "checked_at": ts - 10, "last_ok": True, "https_ok": True,
            "https_ms": 1600, "rate": 2.2, "rate_total": 1.6,
            "exit_ip": "10.0.1.2", "residential": False,
        },
        "sstp://vpn1.opengw.net:443": {
            "proto": "sstp", "host": "vpn1.opengw.net", "port": 443,
            "checked_at": ts - 10, "last_ok": True,
            "rate": 0.25, "rate_total": 0.18,
            "exit_ip": "24.1.2.3", "residential": True,
        },
    }
    text, top = m.build_add_txt(state, ts, ["e1.example.com", "e2.example.com"])
    lines = text.strip().splitlines()
    # 3 个出口 × 2 条入口线 = 6 行，同 /24 的第二个节点延后或被补齐后仍应正常输出
    assert len(lines) == 6
    assert len(top) == 3
    assert "美国-高速-01-线1$socks5://10.0.1.1:1080" in lines[0]
    assert "sstp://vpn:vpn@vpn1.opengw.net:443" in text
