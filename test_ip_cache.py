import sqlite3
import pytest
import ip_cache
from unittest.mock import MagicMock
from datetime import datetime, timedelta, timezone

@pytest.fixture
def conn_with_cache():
    conn = sqlite3.connect(":memory:")
    ip_cache.init_cache_db(conn)
    return conn


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.check_ip.return_value = {"abuseConfidenceScore": 85}
    return client


def test_cache_miss_calls_api(conn_with_cache, mock_client):
    score = ip_cache.get_score("203.0.113.42", conn_with_cache, mock_client)

    assert score == 85
    assert mock_client.check_ip.call_count == 1


def test_cache_hit_skips_api(conn_with_cache, mock_client):
    first = ip_cache.get_score("203.0.113.42", conn_with_cache, mock_client)
    second = ip_cache.get_score("203.0.113.42", conn_with_cache, mock_client)

    assert first == second == 85
    assert mock_client.check_ip.call_count == 1


def test_cache_expired_refetches(conn_with_cache, mock_client):
    ip_cache.get_score("203.0.113.42", conn_with_cache, mock_client, ttl_hours=24)

    mock_client.check_ip.return_value = {"abuseConfidenceScore": 92}
    score = ip_cache.get_score("203.0.113.42", conn_with_cache, mock_client, ttl_hours=0)

    assert score == 92
    assert mock_client.check_ip.call_count == 2

    cached = ip_cache.get_cached_score(conn_with_cache, "203.0.113.42", ttl_hours=24)
    assert cached == 92

def test_checked_status_since(conn_with_cache):
    conn_with_cache.executemany(
        "INSERT INTO ip_cache(ip, score, checked_at) VALUES (?, ?, ?)",
        [
        ("203.0.113.5",  10, "2026-12-01T10:00:00+00:00"),
        ("198.51.100.7", 40, "2026-12-08T10:00:00+00:00"),
        ("192.0.2.10",   80, "2026-12-10T10:00:00+00:00"),
        ],
    )
    cutoff = datetime(2026, 12, 5, tzinfo=timezone.utc)
    rows = ip_cache.get_checked_since(conn_with_cache, cutoff)
    assert [row[0] for row in rows] == ["192.0.2.10", "198.51.100.7"]

def test_get_scores_for_filters_by_ip_and_score(conn_with_cache):
    conn_with_cache.executemany(
        "INSERT INTO ip_cache (ip, score, checked_at) VALUES (?, ?, ?)",
        [
            ("203.0.113.5",  90, "2026-12-10T10:00:00+00:00"),
            ("198.51.100.7", 10, "2026-12-10T10:00:00+00:00"),
            ("192.0.2.10",   80, "2026-12-10T10:00:00+00:00"),
        ],
    )
    conn_with_cache.commit()
    rows = ip_cache.get_scores_for(conn_with_cache, ["198.51.100.7", "192.0.2.10"], 30)
    assert [row[0] for row in rows] == ["192.0.2.10"]

def test_get_scores_for_empty_list(conn_with_cache):
    conn_with_cache.executemany(
        "INSERT INTO ip_cache (ip, score, checked_at) VALUES (?, ?, ?)",
        [
            ("203.0.113.5",  90, "2026-12-10T10:00:00+00:00"),
            ("198.51.100.7", 10, "2026-12-10T10:00:00+00:00"),
            ("192.0.2.10",   80, "2026-12-10T10:00:00+00:00"),
        ],
    )
    conn_with_cache.commit()
    rows = ip_cache.get_scores_for(conn_with_cache, [], 30)
    assert rows == []