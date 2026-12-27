"""Isolation Forest over stored events. Results go to PostgreSQL and Redis.

The threat feed columns (flagged, is_malicious, is_botnet) and severity, which is
derived from them, are left out of the features. Otherwise the model only repeats
what the blocklist lookup already said.
"""
import json
import pickle
from datetime import datetime, timezone

import pandas as pd
import redis
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder

from settings import REDIS_HOST, REDIS_PORT, get_db

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=0)

def load_data():
    conn = get_db()
    df = pd.read_sql('''
        SELECT source_ip, dest_ip, event_type, severity, 
               username, bytes, is_malicious, is_botnet, flagged
        FROM logs ORDER BY created_at DESC LIMIT 1000
    ''', conn)
    conn.close()
    return df

def preprocess(df):
    le = LabelEncoder()
    df['event_type_enc'] = le.fit_transform(df['event_type'])
    df['username_enc'] = le.fit_transform(df['username'])
    features = ['event_type_enc', 'username_enc', 'bytes']
    return df[features]

def train_model(X):
    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42
    )
    model.fit(X)
    r.set('siem_isolation_forest', pickle.dumps(model))
    print("[+] Model trained and saved to Redis")
    return model

def detect_anomalies(model, X, df):
    predictions = model.predict(X)
    scores = model.decision_function(X)
    anomalies = []
    for i, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1:  # Anomaly detected
            anomaly = {
                "index": i,
                "source_ip": df.iloc[i]['source_ip'],
                "event_type": df.iloc[i]['event_type'],
                "severity": df.iloc[i]['severity'],
                "anomaly_score": round(float(score), 4),
                "is_known_threat": bool(df.iloc[i]['flagged']),
                "detected_at": datetime.now(timezone.utc).isoformat()
            }
            anomalies.append(anomaly)
            r.lpush('anomalies', json.dumps(anomaly))
            r.ltrim('anomalies', 0, 999)  # Keep last 1000
    return anomalies

def store_anomalies(anomalies):
    conn = get_db()
    cur = conn.cursor()
    for a in anomalies:
        cur.execute('''
            INSERT INTO alerts (timestamp, source_ip, alert_type, severity, description)
            VALUES (%s, %s, %s, %s, %s)
        ''', (
            a["detected_at"], a["source_ip"],
            "anomaly", a["severity"],
            f"Unusual event from {a['source_ip']} - Score: {a['anomaly_score']}"
        ))
    conn.commit()
    cur.close()
    conn.close()

def run():
    print("[*] Anomaly detector starting")
    print("[*] Loading data from PostgreSQL...")
    df = load_data()
    print(f"[+] Loaded {len(df)} logs for training")
    X = preprocess(df)
    print("[*] Training Isolation Forest model...")
    model = train_model(X)
    print("[*] Running anomaly detection...")
    anomalies = detect_anomalies(model, X, df)
    print(f"\n[+] Found {len(anomalies)} anomalies!")
    store_anomalies(anomalies)
    print("\n[*] Top 10 Anomalies:")
    for a in sorted(anomalies, key=lambda x: x['anomaly_score'])[:10]:
        known = "KNOWN THREAT" if a['is_known_threat'] else "NEW ANOMALY"
        print(f"  [{known}] {a['event_type']} from {a['source_ip']} | Score: {a['anomaly_score']}")

if __name__ == "__main__":
    run()
