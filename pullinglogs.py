import re
import ipaddress
import logging
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import argparse
import socket
import sqlite3
import os
from abuseipdb_client import AbuseIPDBClient, AbuseIPDBError
from dotenv import load_dotenv
from ip_cache import init_cache_db, get_score, get_scores_for

log = logging.getLogger(__name__)

PATTERN = re.compile(
    r"(?P<timestamp>[A-Za-z]+ +\d+ \d+:\d+:\d+) server sshd\[\d+\]: "
    r"(?P<event>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

def detect_compromised(entries, threshold=5, window=timedelta(minutes=5), year=2026):
    failures_by_ip = defaultdict(list)
    successes = []
    flagged = []
    for entry in entries:
        when = datetime.strptime(f"{year} {entry['timestamp']}", "%Y %b %d %H:%M:%S")
        if entry["event"] == "failed":
            failures_by_ip[entry["ip"]].append(when)
        elif entry["event"] == "accepted":
            successes.append((entry["user"], entry["ip"], when))
    for user, ip, when in successes:
        cutoff = when - window
        times = failures_by_ip[ip]      
        count = 0
        for t in times:
            if cutoff <= t < when:
                count += 1
        if count >= threshold:
            flagged.append({"ip": ip, "user": user, "timestamp": when, "failures": count})
    return flagged

def compromised_section(compromised):
    lines = ["COMPROMISED (failures followed by a successful login)"]
    if not compromised:
        lines.append('No compromised logins detected.')
    for item in sorted(compromised, key=lambda item: item["failures"], reverse=True):
        ip = item["ip"]
        user = item["user"]
        failures = item["failures"]
        time = item["timestamp"]
        lines.append(f"{ip:<16}{user:<10}{failures:<5}{time}")
    return lines

def has_burst(timestamps, threshold, window):
    left = 0
    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] >= window:
            left = left + 1
        count = right - left + 1
        if count >= threshold:
            return True
    return False

def detect_brute_force(entries, threshold=5, window=timedelta(minutes=5), year=2026):
    groups = defaultdict(list)
    for entry in entries:
        if entry["event"] == "failed":
            when = datetime.strptime(f"{year} {entry['timestamp']}", "%Y %b %d %H:%M:%S")
            groups[entry["ip"]].append(when)

    flagged = []
    for ip, times in groups.items():
        times.sort()
        if has_burst(times, threshold, window):
            flagged.append(ip)
    return flagged

def brute_force_section(flagged, compromised):
    lines = ["BRUTE FORCE (burst of failed logins)"]
    if not flagged:
        lines.append("No brute-force activity detected.")
        return lines
    compromised_ips = set()
    for item in compromised:
        compromised_ips.add(item["ip"])
    for ip in flagged:
        label = "(also compromised)" if ip in compromised_ips else ""
        lines.append(f"{ip:<16}{label}")
    return lines

def count_failed_by_ip(entries):
    failed_ips = [entry["ip"] for entry in entries if entry["event"] == "failed"]
    return Counter(failed_ips)

def top_offenders(entries, n=3):
    counts = count_failed_by_ip(entries)
    return counts.most_common(n)

def top_offenders_section(offenders, client=None, conn=None):
    lines = ["TOP OFFENDERS (total failed logins)"]
    if not offenders:
        lines.append("No failed logins recorded.")
        return lines
    for ip, count in offenders:
        name = resolve_hostname(ip)
        shown = name or "no hostname"
        line = f"{ip:<16}{count:<10}{shown:<25}"
        if client is not None and conn is not None:
            try:
                score = get_score(ip, conn, client)
            except AbuseIPDBError as e:
                log.warning("score lookup failed for %s: %s", ip, e)
                score = "unknown"
            line = line +f" Score: {score}"
        lines.append(line)
    return lines

def parse_line(line):
    match = PATTERN.search(line)
    if not match:
        return None
    
    ip = match.group("ip")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        log.warning("Skipping line with invalid IP %r: %s", ip, line)
        return None
    
    return {
        "timestamp": match.group("timestamp"),
        "event": match.group("event").lower(),
        "user": match.group("user"),
        "ip": ip,
    }

def parse_log(lines):
    results = []
    for line in lines:
        result = parse_line(line)
        if result is not None:
            results.append(result)
    return results

def build_report(entries, threshold=5, window=timedelta(minutes=5), year=2026, n=3, client=None, conn=None):
    report = []
    result = detect_compromised(entries, threshold=threshold, window=window, year=year)
    flagged = detect_brute_force(entries, threshold=threshold, window=window, year=year)
    report.extend(compromised_section(result))
    report.append("")
    report.extend(brute_force_section(flagged, result))
    report.append("")
    report.extend(top_offenders_section(top_offenders(entries, n=n), client=client, conn=conn))
    return "\n".join(report)

def repeat_offenders(entries, conn, min_failures=3, min_score=50):
    result = []
    counts = count_failed_by_ip(entries)
    frequent = [ip for ip, n in counts.items() if n >= min_failures]
    rows = get_scores_for(conn, frequent, min_score)
    for ip, score, checked_at in rows:
        result.append({"ip": ip, "failures": counts[ip], "score": score})
    return result

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile", help="path to the log file")
    parser.add_argument("-t", "--threshold", type=int, default=2)
    parser.add_argument("-w", "--window", type=int, default=5)
    parser.add_argument("-y", "--year", type=int, default=2026)
    parser.add_argument("-n", "--top", type=int, default=3)
    parser.add_argument("-e", "--enrich", action="store_true", help="look up each top offender's AbuseIPDB score (cached in SQLite) and add it to the report")

    args = parser.parse_args(argv)

    with open(args.logfile, encoding="utf-8") as f:
        lines = f.read().splitlines()

    entries = parse_log(lines)

    conn = None
    client = None
    if args.enrich:
        load_dotenv()
        conn = sqlite3.connect("logins.db")
        init_cache_db(conn)
        client = AbuseIPDBClient(api_key=os.environ["ABUSEIPDB_API_KEY"])
    try:
        report = build_report(entries, threshold=args.threshold, window=timedelta(minutes=args.window), year=args.year, n=args.top, client=client, conn=conn)
    finally:
        if conn is not None:
            conn.close()

    failed = count_failed_by_ip(entries)
    offenders = top_offenders(entries, n=args.top)
    
    return "\n".join([str(failed), str(offenders), report])

def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(main())