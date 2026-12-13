import abuseipdb_client
import sqlite3
from datetime import datetime, timedelta, timezone

def init_cache_db(conn):
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS ip_cache (ip TEXT PRIMARY KEY,score INTEGER,checked_at TEXT)")
    conn.commit()

def get_cached_score(conn, ip, ttl_hours=24):
    cur = conn.cursor()
    cur.execute("SELECT score, checked_at FROM ip_cache WHERE ip = ?", (ip, ))
    result = cur.fetchone()
    if result is None:
        return None
    score, checked_at_str = result
    checked_at = datetime.fromisoformat(checked_at_str)
    age = datetime.now(timezone.utc) - checked_at
    if age < timedelta(hours = ttl_hours):
        return score
    else:
        return None

def cache_score(conn, ip, score):
    cur = conn.cursor()
    current_time = datetime.now(timezone.utc).isoformat()
    cur.execute("INSERT OR REPLACE INTO ip_cache (ip, score, checked_at) VALUES(?, ?, ?)", (ip, score, current_time))
    conn.commit()

def get_score(ip, conn, client, ttl_hours=24):
    cached_score = get_cached_score(conn, ip, ttl_hours)
    if cached_score is not None:
        return cached_score
    else:
        result = client.check_ip(ip)
        score_out = result["abuseConfidenceScore"]
        cache_score(conn, ip, score_out)
        return score_out

def get_checked_since(conn, since):
    cur = conn.cursor()
    cur.execute("SELECT ip, score, checked_at FROM ip_cache WHERE checked_at >= ? ORDER BY checked_at DESC", (since.isoformat(),))
    return cur.fetchall()

def get_scores_for(conn, ips, min_score=0):
    if not ips:
        return []
    ip_search = ",".join("?" * len(ips))
    query = f"SELECT ip, score, checked_at FROM ip_cache WHERE ip IN ({ip_search}) AND score >= ? ORDER BY score DESC"
    return conn.execute(query, list(ips)+[min_score]).fetchall()