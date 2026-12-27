"""Generates sample log events and publishes them to Kafka.

The events are random. The threat feeds are real, so about 30% of events use a
source IP that is on a public blocklist and should be flagged.
"""
import json
import os
import time
import random
from datetime import datetime, timezone
from kafka import KafkaProducer

from collector.threat_feeds import ThreatFeedManager
from settings import KAFKA_SERVERS, KAFKA_TOPIC

INTERVAL = float(os.getenv("COLLECT_INTERVAL", "2"))

feeds = ThreatFeedManager()
feeds.load_all()

producer = KafkaProducer(
    bootstrap_servers=KAFKA_SERVERS,
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

KNOWN_BAD_IPS = list(feeds.malicious_ips | feeds.botnet_ips)[:50]
NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 254)]

def collect_log():
    # 30% chance of using a blocklisted IP
    if random.random() < 0.3 and KNOWN_BAD_IPS:
        source_ip = random.choice(KNOWN_BAD_IPS)
    else:
        source_ip = random.choice(NORMAL_IPS)

    threat_check = feeds.check_ip(source_ip)

    log = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "dest_ip": f"10.0.0.{random.randint(1,254)}",
        "event_type": random.choice(["login", "failed_login", "port_scan", "file_access", "network_traffic"]),
        "severity": "critical" if threat_check["is_malicious"] or threat_check["is_botnet"] else random.choice(["low", "medium", "high"]),
        "user": random.choice(["admin", "analyst", "root", "unknown"]),
        "bytes": random.randint(100, 99999),
        "threat_intel": {
            "is_malicious": threat_check["is_malicious"],
            "is_botnet": threat_check["is_botnet"],
            "threat_type": threat_check["threat_type"]
        },
        "cisa_cve_count": len(feeds.known_cves),
        "flagged": threat_check["is_malicious"] or threat_check["is_botnet"]
    }

    producer.send(KAFKA_TOPIC, log)

    flag = "THREAT" if log["flagged"] else "CLEAN"
    print(f"[{flag}] {log['event_type']} from {source_ip} | Severity: {log['severity']} | Type: {threat_check['threat_type']}")
    return log

if __name__ == "__main__":
    print("[*] Collector started")
    while True:
        collect_log()
        time.sleep(INTERVAL)
