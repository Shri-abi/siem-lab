"""LSTM that predicts whether the last event in a window of 10 is on a blocklist.

Trained only on fields a log source would give us. See the README for results.
"""
import math
import pickle

import redis
import torch
import torch.nn as nn

from settings import REDIS_HOST, REDIS_PORT, get_db

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=0)

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((v/len(s)) * math.log2(v/len(s)) for v in freq.values())

ACTION_MAP = {"login": 0, "failed_login": 1, "port_scan": 2,
              "file_access": 3, "network_traffic": 4}


def features(src, dst, action, byt, created_at):
    """One event as a vector. The label and anything derived from it stay out."""
    hour = created_at.hour + created_at.minute / 60
    return [
        shannon_entropy(src or ""),
        shannon_entropy(dst or ""),
        float(ACTION_MAP.get(action, 0)),
        float(byt or 0) / 100000.0,
        math.sin(2 * math.pi * hour / 24),
        math.cos(2 * math.pi * hour / 24),
    ]


class EventLSTM(nn.Module):
    def __init__(self, input_dim=6, hidden_dim=64, num_layers=2, dropout=0.2):
        super().__init__()
        self.lstm = nn.LSTM(
            input_dim, hidden_dim,
            num_layers=num_layers,
            dropout=dropout,
            batch_first=True
        )
        self.fc1 = nn.Linear(hidden_dim, input_dim)
        self.fc2 = nn.Linear(input_dim, 2)
        self.relu = nn.ReLU()
        self.dropout = nn.Dropout(dropout)

    def forward(self, x):
        lstm_out, _ = self.lstm(x)
        last_hidden = lstm_out[:, -1, :]  # last timestep
        out = self.relu(self.fc1(self.dropout(last_hidden)))
        return self.fc2(out)

def load_sequences(seq_len=10):
    conn = get_db()
    cur = conn.cursor()
    cur.execute('''
        SELECT source_ip, dest_ip, event_type, bytes, created_at, flagged
        FROM logs ORDER BY created_at ASC LIMIT 2000
    ''')
    rows = cur.fetchall()
    cur.close()
    conn.close()

    vectors = [features(*row[:5]) for row in rows]
    sequences, labels = [], []
    for i in range(len(rows) - seq_len + 1):
        sequences.append(vectors[i:i + seq_len])
        labels.append(1 if rows[i + seq_len - 1][5] else 0)

    return torch.tensor(sequences, dtype=torch.float32), torch.tensor(labels, dtype=torch.long)

def train():
    print("[*] LSTM detector starting")
    print("[*] Loading temporal sequences from PostgreSQL...")
    X, y = load_sequences(seq_len=10)
    print(f"[+] Loaded {len(X)} sequences | Threats: {y.sum().item()} | Clean: {(y==0).sum().item()}")

    split = int(0.8 * len(X))
    X_train, X_val = X[:split], X[split:]
    y_train, y_val = y[:split], y[split:]

    model = EventLSTM(input_dim=6, hidden_dim=64, num_layers=2, dropout=0.2)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-2)

    # Class imbalance, computed on the training split only
    weight = torch.tensor([1.0, (y_train==0).sum().item() / max((y_train==1).sum().item(), 1)])
    criterion = nn.CrossEntropyLoss(weight=weight)

    print("[*] Training LSTM model ")
    best_val_loss = float('inf')
    best_state = None
    patience_counter = 0

    for epoch in range(100):
        model.train()
        optimizer.zero_grad()
        out = model(X_train)
        loss = criterion(out, y_train)
        loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            val_out = model(X_val)
            val_loss = criterion(val_out, y_val)
            val_preds = val_out.argmax(dim=1)
            val_acc = (val_preds == y_val).float().mean()

        if val_loss < best_val_loss:
            best_val_loss = val_loss
            patience_counter = 0
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        else:
            patience_counter += 1
            if patience_counter >= 5:
                for g in optimizer.param_groups:
                    g['lr'] *= 0.5
                patience_counter = 0
                print(f"  [!] LR halved at epoch {epoch+1}")

        if (epoch + 1) % 10 == 0:
            print(f"  Epoch {epoch+1}/100 | Loss: {loss.item():.4f} | Val Loss: {val_loss.item():.4f} | Val Acc: {val_acc.item():.4f}")

    # Score the best checkpoint, not the last epoch
    model.load_state_dict(best_state)
    r.set('siem_lstm', pickle.dumps(best_state))
    model.eval()
    with torch.no_grad():
        val_out = model(X_val)
        preds = val_out.argmax(dim=1)
        tp = ((preds == 1) & (y_val == 1)).sum().item()
        fp = ((preds == 1) & (y_val == 0)).sum().item()
        fn = ((preds == 0) & (y_val == 1)).sum().item()
        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        f1 = 2 * precision * recall / max(precision + recall, 1e-8)

    base = y_val.float().mean().item()
    print(f"\nValidation: precision {precision:.3f}, recall {recall:.3f}, F1 {f1:.3f}")
    print(f"Flagging every event would give: precision {base:.3f}, recall 1.000, F1 {2*base/(1+base):.3f}")


if __name__ == "__main__":
    train()
