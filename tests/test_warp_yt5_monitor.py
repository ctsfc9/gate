import warp_yt5_monitor as mon


def test_build_candidate_nodes_distributes_regions_and_backends():
    proxyips = [
        ("JP", "1.1.1.1:443"),
        ("JP", "1.1.1.2:443"),
        ("US", "2.2.2.1:443"),
        ("SG", "3.3.3.1:443"),
    ]
    nodes = mon.build_candidate_nodes(proxyips, max_candidates=4)
    assert len(nodes) == 4
    # 区域交错：JP, US, SG, JP
    assert "-JP-" in nodes[0]["name"]
    assert "-US-" in nodes[1]["name"]
    assert "-SG-" in nodes[2]["name"]
    assert "-JP-" in nodes[3]["name"]
    # 后端轮转：ygwr(ss), lus(ss), ctsfc(vless)
    assert nodes[0]["type"] == "ss"
    assert nodes[1]["type"] == "ss"
    assert nodes[2]["type"] == "vless"
    assert "proxyip=2.2.2.1:443" in nodes[1]["plugin-opts"]["path"]
    assert nodes[2]["ws-opts"]["path"] == "/proxyip=3.3.3.1:443"


def test_select_top_clean_nodes_keeps_diversity_and_speed_order():
    passed = [
        {"name": "CF-ygwr-JP-1.1#1", "kbps": 900.0, "ttfb_ms": 200, "delay_ms": 80, "node": {"name": "CF-ygwr-JP-1.1#1"}},
        {"name": "CF-ygwr-US-2.2#2", "kbps": 850.0, "ttfb_ms": 210, "delay_ms": 90, "node": {"name": "CF-ygwr-US-2.2#2"}},
        {"name": "CF-lus-SG-3.3#3", "kbps": 700.0, "ttfb_ms": 250, "delay_ms": 110, "node": {"name": "CF-lus-SG-3.3#3"}},
        {"name": "CF-ctsfc-KR-4.4#4", "kbps": 650.0, "ttfb_ms": 260, "delay_ms": 120, "node": {"name": "CF-ctsfc-KR-4.4#4"}},
    ]
    top = mon.select_top_clean_nodes(passed, limit=3)
    assert [x["name"] for x in top] == [
        "CF-ygwr-JP-1.1#1",
        "CF-lus-SG-3.3#3",
        "CF-ctsfc-KR-4.4#4",
    ]
