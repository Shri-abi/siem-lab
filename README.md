# SIEM Lab

A small SIEM I built to learn how the parts of one fit together: collecting events, checking them against threat feeds, storing them, raising alerts and showing them on a dashboard.

```
collector -> Kafka -> parser -> PostgreSQL -> API -> dashboard
    |                              |
threat feeds                 detectors -> Redis
```

## What it does

- **Collector** creates sample events (logins, port scans, file access) and publishes them to Kafka. It checks each source IP against blocklists from Feodo Tracker and Emerging Threats.
- **Parser** reads the events from Kafka and stores them. An event from a blocklisted IP also becomes an alert.
- **Detectors** are an Isolation Forest that picks out unusual events and an LSTM that looks at runs of 10 events.
- **API** (FastAPI) serves events, alerts, top sources and anomalies to the dashboard.

The feeds are real. The events are not: they are random, and about 30% are given a blocklisted IP on purpose.

## What I found

In a test run of 1,756 events, all 534 flagged events came from blocklisted IPs, and none of the internal IPs were flagged.

The LSTM was a useful failure. In my first version the blocklist result was one of its inputs, so it could see the answer and its score meant nothing. With that removed it found none of the threats. That makes sense: the events are random, so there is no pattern in the sequence to learn. It needs real logs before its score means anything.

The LSTM layout and the entropy and time features follow [A Unified Log-Processing Framework for Multi-Source SIEM-Based Intrusion Detection](https://docs.lib.purdue.edu/purduepolygradsymposium/2026fall/presentations/9) by Zhenyu Wan, Pinruei Chen and Baijian Yang (Purdue Polytechnic Graduate Student Poster Symposium, 2026).

## Run it

You need Docker and Python 3.11 or newer.

```bash
cp .env.example .env          # set your own password
docker compose up -d
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
set -a; . ./.env; set +a
```

Then, each in its own terminal with the same environment:

```bash
python -m parser.parser
python -m collector.collector
uvicorn api.main:app --port 8000
python -m http.server 8080 --bind 127.0.0.1 --directory dashboard
```

Open http://localhost:8080. After a few hundred events, run the detectors:

```bash
python -m detectors.anomaly_detector
python -m detectors.lstm_detector
```

Run the tests with `pytest`.

## Limits

- Sample events only. Next step is replaying a public log dataset.
- The API has no login, and Redis and Kafka have no passwords. Everything listens on localhost, so keep it there.
- The ThreatFox feed has changed format and currently fails to load. The other feeds still work.
