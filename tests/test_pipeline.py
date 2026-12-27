from datetime import datetime, timezone

import pandas as pd
import pytest

from collector.threat_feeds import ThreatFeedManager
from detectors.anomaly_detector import preprocess
from detectors.lstm_detector import features, shannon_entropy
from parser.parser import parse_log


@pytest.fixture
def feeds():
    f = ThreatFeedManager()
    f.malicious_ips = {"203.0.113.5"}
    f.botnet_ips = {"203.0.113.9"}
    return f


@pytest.mark.parametrize("ip,malicious,botnet,kind", [
    ("203.0.113.5", True, False, "malicious_ip"),
    ("203.0.113.9", False, True, "botnet_c2"),
    ("192.168.1.10", False, False, "clean"),
])
def test_feed_lookup(feeds, ip, malicious, botnet, kind):
    r = feeds.check_ip(ip)
    assert (r["is_malicious"], r["is_botnet"], r["threat_type"]) == (malicious, botnet, kind)


def test_parser_keeps_verdict_and_handles_missing_intel():
    log = {"source_ip": "203.0.113.9", "user": "root", "flagged": True,
           "threat_intel": {"is_botnet": True, "threat_type": "botnet_c2"}}
    parsed = parse_log(log)
    assert parsed["username"] == "root" and parsed["flagged"] and parsed["is_botnet"]
    assert parse_log({"source_ip": "10.0.0.1"})["threat_type"] == "clean"


def test_entropy():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("ab") == pytest.approx(1.0)


def test_models_do_not_see_the_label():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert len(features("10.0.0.1", "10.0.0.2", "login", 500, now)) == 6
    df = pd.DataFrame({"event_type": ["login"], "username": ["root"], "bytes": [1],
                       "severity": ["critical"], "is_malicious": [True],
                       "is_botnet": [False], "flagged": [True]})
    assert not {"flagged", "is_malicious", "is_botnet"} & set(preprocess(df).columns)
    assert not any("severity" in c for c in preprocess(df).columns)
