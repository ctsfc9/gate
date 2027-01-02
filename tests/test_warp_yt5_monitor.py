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


def test_check_innertube_ios_rejects_login_required():
    import io
    import json

    class FakeResp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeOpener:
        def __init__(self, payload):
            self._payload = payload

        def open(self, req, timeout=8):
            return FakeResp(json.dumps(self._payload).encode("utf-8"))

    ok_bad, reason_bad = mon.check_innertube_ios(FakeOpener({"playabilityStatus": {"status": "LOGIN_REQUIRED"}}))
    assert not ok_bad
    assert reason_bad == "ios_LOGIN_REQUIRED"

    ok_good, reason_good = mon.check_innertube_ios(FakeOpener({"playabilityStatus": {"status": "OK"}}))
    assert ok_good
    assert reason_good == "ok"


def test_fetch_innertube_ios_details_handles_http_429_and_picks_stream():
    import email.message
    import io
    import json
    import urllib.error

    class Err429Opener:
        def open(self, req, timeout=8):
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", email.message.Message(), None)

    ok_429, reason_429, url_429, _ = mon.fetch_innertube_ios_details(Err429Opener())
    assert not ok_429
    assert reason_429 == "ios_http_429"
    assert url_429 is None

    class FakeResp(io.BytesIO):
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class StreamOpener:
        def open(self, req, timeout=8):
            payload = {
                "playabilityStatus": {"status": "OK"},
                "streamingData": {
                    "adaptiveFormats": [
                        {"contentLength": "1234", "url": "https://rr1.googlevideo.com/small"},
                        {"contentLength": "987654", "url": "https://rr1.googlevideo.com/large"},
                    ]
                },
            }
            return FakeResp(json.dumps(payload).encode("utf-8"))

    ok_s, reason_s, url_s, _ = mon.fetch_innertube_ios_details(StreamOpener())
    assert ok_s
    assert reason_s == "ok"
    assert url_s == "https://rr1.googlevideo.com/large"


def test_interleave_alive_by_backend_spreads_requests():
    alive = [
        ("CF-ygwr-US-1.1#1", 40),
        ("CF-ygwr-US-1.2#2", 42),
        ("CF-lus-JP-2.1#3", 50),
        ("CF-ctsfc-SG-3.1#4", 60),
    ]
    ordered = mon.interleave_alive_by_backend(alive)
    assert [name for name, _ in ordered] == [
        "CF-ygwr-US-1.1#1",
        "CF-lus-JP-2.1#3",
        "CF-ctsfc-SG-3.1#4",
        "CF-ygwr-US-1.2#2",
    ]


def test_handle_empty_yt_passed_graceful_by_default():
    import pytest

    mon.handle_empty_yt_passed(fail_on_empty=False)
    with pytest.raises(RuntimeError):
        mon.handle_empty_yt_passed(fail_on_empty=True)
