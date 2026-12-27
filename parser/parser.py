import json

from kafka import KafkaConsumer

from settings import KAFKA_SERVERS, KAFKA_TOPIC, get_db

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id SERIAL PRIMARY KEY,
            timestamp TIMESTAMPTZ,
            source_ip VARCHAR(50),
            dest_ip VARCHAR(50),
            event_type VARCHAR(50),
            severity VARCHAR(20),
            username VARCHAR(50),
            bytes INTEGER,
            is_malicious BOOLEAN,
            is_botnet BOOLEAN,
            threat_type VARCHAR(50),
            flagged BOOLEAN,
            created_at TIMESTAMPTZ DEFAULT NOW()
        )
    ''')
    cur.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            timestamp TIMESTAMPTZ,
            source_ip VARCHAR(50),
            alert_type VARCHAR(100),
            severity VARCHAR(20),
            description TEXT,
            created_at TIMESTAMPTZ DEFAULT NOW()
        )
    ''')
    conn.commit()
    cur.close()
    conn.close()
    print("[+] Database initialized")

def parse_log(raw_log):
    parsed = {
        "timestamp": raw_log.get("timestamp"),
        "source_ip": raw_log.get("source_ip"),
        "dest_ip": raw_log.get("dest_ip"),
        "event_type": raw_log.get("event_type"),
        "severity": raw_log.get("severity"),
        "username": raw_log.get("user"),
        "bytes": raw_log.get("bytes"),
        "is_malicious": raw_log.get("threat_intel", {}).get("is_malicious", False),
        "is_botnet": raw_log.get("threat_intel", {}).get("is_botnet", False),
        "threat_type": raw_log.get("threat_intel", {}).get("threat_type", "clean"),
        "flagged": raw_log.get("flagged", False)
    }
    return parsed

def store_log(parsed):
    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
        INSERT INTO logs (timestamp, source_ip, dest_ip, event_type, severity, username, bytes, is_malicious, is_botnet, threat_type, flagged)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ''', (
        parsed["timestamp"], parsed["source_ip"], parsed["dest_ip"],
        parsed["event_type"], parsed["severity"], parsed["username"],
        parsed["bytes"], parsed["is_malicious"], parsed["is_botnet"],
        parsed["threat_type"], parsed["flagged"]
    ))

    if parsed["flagged"]:
        cur.execute('''
            INSERT INTO alerts (timestamp, source_ip, alert_type, severity, description)
            VALUES (%s, %s, %s, %s, %s)
        ''', (
            parsed["timestamp"], parsed["source_ip"],
            parsed["threat_type"], parsed["severity"],
            f"Threat detected from {parsed['source_ip']} - {parsed['event_type']}"
        ))

    conn.commit()
    cur.close()
    conn.close()

def run_parser():
    init_db()
    consumer = KafkaConsumer(
        KAFKA_TOPIC,
        bootstrap_servers=KAFKA_SERVERS,
        value_deserializer=lambda v: json.loads(v.decode('utf-8')),
        auto_offset_reset='latest',
        group_id='siem-parser'
    )
    print("[*] Parser started, waiting for logs")
    for message in consumer:
        raw_log = message.value
        parsed = parse_log(raw_log)
        store_log(parsed)
        status = "ALERT STORED" if parsed["flagged"] else "LOG STORED"
        print(f"[{status}] {parsed['event_type']} from {parsed['source_ip']} | {parsed['severity']}")

if __name__ == "__main__":
    run_parser()
