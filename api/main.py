from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import json
from datetime import datetime, timezone

import redis

from settings import REDIS_HOST, REDIS_PORT
from settings import get_db as db

app = FastAPI(title="SIEM Lab API", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8080"],
    allow_methods=["GET"],
)

r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=0)

@app.get("/")
def root():
    return {"name":"SIEM Lab","version":"2.0.0","status":"running"}

@app.get("/stats")
def stats():
    conn=db(); cur=conn.cursor()
    cur.execute("SELECT COUNT(*) FROM logs"); total=cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM logs WHERE flagged=true"); threats=cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts"); alerts=cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM logs WHERE is_malicious=true"); mal=cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM logs WHERE severity='critical'"); crit=cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM logs WHERE is_botnet=true"); botnet=cur.fetchone()[0]
    cur.close(); conn.close()
    return {
        "total_logs": total,
        "total_threats": threats,
        "total_alerts": alerts,
        "malicious_ips": mal,
        "critical_events": crit,
        "botnet_hits": botnet,
        "threat_rate": round((threats/total)*100,2) if total>0 else 0,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

@app.get("/logs")
def logs(limit:int=50, severity:str=None, flagged:bool=None):
    conn=db(); cur=conn.cursor()
    q="SELECT id,timestamp,source_ip,dest_ip,event_type,severity,username,bytes,is_malicious,flagged,threat_type FROM logs WHERE 1=1"
    params=[]
    if severity: q+=" AND severity=%s"; params.append(severity)
    if flagged is not None: q+=" AND flagged=%s"; params.append(flagged)
    q+=" ORDER BY created_at DESC LIMIT %s"; params.append(limit)
    cur.execute(q,params); rows=cur.fetchall()
    cur.close(); conn.close()
    return [{"id":r[0],"timestamp":str(r[1]),"source_ip":r[2],"dest_ip":r[3],
             "event_type":r[4],"severity":r[5],"username":r[6],"bytes":r[7],
             "is_malicious":r[8],"flagged":r[9],"threat_type":r[10]} for r in rows]

@app.get("/alerts")
def alerts(limit:int=20, severity:str=None):
    conn=db(); cur=conn.cursor()
    q="SELECT id,timestamp,source_ip,alert_type,severity,description,created_at FROM alerts"
    params=[]
    if severity: q+=" WHERE severity=%s"; params.append(severity)
    q+=" ORDER BY created_at DESC LIMIT %s"; params.append(limit)
    cur.execute(q,params)
    rows=cur.fetchall(); cur.close(); conn.close()
    return [{"id":r[0],"timestamp":str(r[1]),"source_ip":r[2],
             "alert_type":r[3],"severity":r[4],"description":r[5],"created_at":str(r[6])} for r in rows]

@app.get("/threats/top")
def top_threats(limit:int=10):
    conn=db(); cur=conn.cursor()
    cur.execute("SELECT source_ip,COUNT(*) as c FROM logs WHERE flagged=true GROUP BY source_ip ORDER BY c DESC LIMIT %s",(limit,))
    rows=cur.fetchall(); cur.close(); conn.close()
    return [{"source_ip":r[0],"count":r[1]} for r in rows]

@app.get("/threats/timeline")
def timeline():
    conn=db(); cur=conn.cursor()
    cur.execute("""
        SELECT DATE_TRUNC('minute',created_at) as m,
               COUNT(*) as total,
               SUM(CASE WHEN flagged=true THEN 1 ELSE 0 END) as threats
        FROM logs
        WHERE created_at > NOW() - INTERVAL '30 minutes'
        GROUP BY m ORDER BY m ASC
    """)
    rows=cur.fetchall(); cur.close(); conn.close()
    return [{"minute":str(r[0]),"total":r[1],"threats":r[2]} for r in rows]

@app.get("/sources/breakdown")
def sources():
    conn=db(); cur=conn.cursor()
    cur.execute("SELECT event_type,COUNT(*) FROM logs GROUP BY event_type ORDER BY count DESC")
    rows=cur.fetchall(); cur.close(); conn.close()
    return [{"source":r[0],"count":r[1]} for r in rows]

@app.get("/severity/breakdown")
def severity():
    conn=db(); cur=conn.cursor()
    cur.execute("SELECT severity,COUNT(*) FROM logs GROUP BY severity")
    rows=cur.fetchall(); cur.close(); conn.close()
    return {r[0]:r[1] for r in rows}

@app.get("/anomalies")
def anomalies(limit:int=20):
    data=r.lrange('anomalies',0,limit-1)
    return [json.loads(a) for a in data]

@app.get("/graph/nodes")
def graph_nodes():
    conn=db(); cur=conn.cursor()
    cur.execute("""
        SELECT source_ip, dest_ip, event_type, severity, flagged, COUNT(*) as weight
        FROM logs
        WHERE created_at > NOW() - INTERVAL '10 minutes'
        GROUP BY source_ip,dest_ip,event_type,severity,flagged
        ORDER BY weight DESC LIMIT 40
    """)
    rows=cur.fetchall(); cur.close(); conn.close()
    nodes={}; edges=[]
    for r2 in rows:
        src,dst,evt,sev,flag,w=r2
        if src not in nodes: nodes[src]={"id":src,"type":"threat" if flag else "ip","weight":0}
        if dst not in nodes: nodes[dst]={"id":dst,"type":"ip","weight":0}
        nodes[src]["weight"]+=w
        edges.append({"src":src,"dst":dst,"action":evt,"threat":flag,"weight":w})
    return {"nodes":list(nodes.values()),"edges":edges}

@app.get("/health")
def health():
    try:
        conn=db(); conn.close()
        r.ping()
        return {"status":"healthy","db":"ok","redis":"ok"}
    except Exception as e:
        return {"status":"degraded","error":type(e).__name__}
