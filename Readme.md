# AbuseIPDB Client

A small Python client for the [AbuseIPDB](https://www.abuseipdb.com/) `check` endpoint. Give it an IP address and it returns the IP's abuse reputation: a confidence score, report counts, country, ISP and more.

It wraps the HTTP details (URL, API key header, timeouts, retries, status codes) in one class, so the rest of your code only needs to call `check_ip()` and handle clear, specific exceptions. A local SQLite caching layer (`ip_cache.py`) sits on top of it, so repeated lookups of the same IP only hit the API once per TTL window instead of every time.

## Features

- **Input validation before any request.** Invalid IPs are rejected locally with `ipaddress`, so they never use up API quota.
- **API key kept out of the code.** The class takes the key as an argument. The examples read it from an environment variable or a `.env` file.
- **Automatic retries with exponential backoff** (1s, 2s, 4s) for timeouts, connection errors and 5xx server errors.
- **No pointless retries.** Bad keys, bad input and an exhausted daily limit fail immediately, because retrying cannot fix them.
- **Custom exceptions** for each failure type, all inheriting from one base class.
- **Local caching.** `ip_cache.py` stores scores in SQLite with a TTL, so the same IP doesn't cost a fresh API call every time it's looked up.
- **Used by a real tool.** The SSH log analyser's `--enrich` flag uses this client and cache to add abuse scores to its report (see [Used by the log analyser](#used-by-the-log-analyser)).
- **Tested without the network.** Every test uses a mocked `session.get` or a mocked client, so both suites are fast and never spend quota.

## Requirements

- Python 3.9 or newer
- An AbuseIPDB account and API key (a free account is enough)

## Setup

1. Clone the repository and open the folder.

2. Install the dependencies:

   ```bash
   python -m pip install requests python-dotenv pytest pytest-cov
   ```

3. Create your API key at <https://www.abuseipdb.com/account/api>.

4. Create a file named `.env` in the project root:

   ```
   ABUSEIPDB_API_KEY=your_key_here
   ```

   `.env` is listed in `.gitignore`. **Never commit it.** If a key is ever pushed to a public repository, delete it on the AbuseIPDB site and create a new one.

   `.env.example` shows the expected variable name with a placeholder value.

## Usage

```python
import os

from dotenv import load_dotenv

from abuseipdb_client import AbuseIPDBClient, AbuseIPDBError, RateLimitError

load_dotenv()

client = AbuseIPDBClient(api_key=os.environ["ABUSEIPDB_API_KEY"])

try:
    result = client.check_ip("118.25.6.39", max_age_days=90)
    print(result["abuseConfidenceScore"], result["totalReports"])
except RateLimitError:
    print("Daily limit reached. Try again tomorrow.")
except AbuseIPDBError as e:
    print("Lookup failed:", e)
```

`check_ip()` returns the `data` object from the API response. Trimmed example:

```python
{
    "ipAddress": "118.25.6.39",
    "abuseConfidenceScore": 7,
    "countryCode": "CN",
    "usageType": "Data Center/Web Hosting/Transit",
    "isp": "Tencent Cloud Computing (Beijing) Co., Ltd",
    "isTor": False,
    "totalReports": 2,
    "lastReportedAt": "2026-09-17T22:17:21+00:00",
}
```

The score runs from 0 to 100. Higher means the IP has been reported more often and more recently.

### Constructor options

| Parameter     | Default                              | Meaning                                              |
|---------------|--------------------------------------|------------------------------------------------------|
| `api_key`     | required                             | Your AbuseIPDB key                                   |
| `base_url`    | `https://api.abuseipdb.com/api/v2`   | API root, which is useful for pointing at a test server |
| `timeout`     | `10`                                 | Seconds to wait for each request                     |
| `max_retries` | `3`                                  | Retries after the first attempt (so up to 4 requests) |

### `check_ip(ip, max_age_days=90)`

Looks up one IPv4 or IPv6 address. `max_age_days` limits the lookup to reports from the last N days.

## Error handling

Every exception inherits from `AbuseIPDBError`, so you can catch them all at once or one at a time.

| Situation                         | Exception          | Retried?                    |
|-----------------------------------|--------------------|-----------------------------|
| Not a valid IP (checked locally)  | `InvalidIPError`   | No, and no request is sent  |
| HTTP 422 (rejected by the server) | `InvalidIPError`   | No                          |
| HTTP 401 or 403 (bad API key)     | `AuthError`        | No                          |
| HTTP 429 (daily limit reached)    | `RateLimitError`   | No                          |
| HTTP 5xx                          | `ServerError`      | Yes, then raised if retries run out |
| Timeout or connection failure     | `ServerError`      | Yes, then raised if retries run out |
| Any other status code             | `AbuseIPDBError`   | No                          |

When a network error is the cause, the original exception is attached as `__cause__` (using `raise ... from e`), so the full chain shows in tracebacks.

## IP Score Cache

`ip_cache.py` is a SQLite caching layer that sits in front of `AbuseIPDBClient`. It stores each IP's abuse confidence score locally and only calls the real API again once a score goes stale, so a log file that references the same handful of IPs hundreds of times costs one API call per IP, not one per occurrence.

This is the **cache-aside** pattern: callers always go through `get_score()`, which checks the cache first and only reaches the API on a miss.

```python
import sqlite3

from abuseipdb_client import AbuseIPDBClient
import ip_cache

conn = sqlite3.connect("ip_scores.db")
ip_cache.init_cache_db(conn)

client = AbuseIPDBClient(api_key="your_key_here")

score = ip_cache.get_score("118.25.6.39", conn, client)
print(score)
```

The first call for an IP is a miss: it calls `client.check_ip()`, stores the result, and returns it. Any call for the same IP within the TTL window is a hit: it reads straight from SQLite and never touches the network.

### API

| Function | Signature | What it does |
|---|---|---|
| `init_cache_db` | `init_cache_db(conn)` | Creates the `ip_cache` table if it doesn't exist yet |
| `get_cached_score` | `get_cached_score(conn, ip, ttl_hours=24)` | Returns the cached score if one exists and isn't older than `ttl_hours`, otherwise `None` |
| `cache_score` | `cache_score(conn, ip, score)` | Inserts or replaces the stored score and timestamp for an IP |
| `get_score` | `get_score(ip, conn, client, ttl_hours=24)` | The entry point: checks the cache, falls back to `client.check_ip()` on a miss, caches the result, and returns the score |

`conn` is a plain `sqlite3.Connection` passed in by the caller. This module never opens or closes it, so the caller controls the connection's lifetime.

### Table schema

```sql
CREATE TABLE ip_cache (
    ip         TEXT PRIMARY KEY,
    score      INTEGER,
    checked_at TEXT
);
```

`ip` is the primary key, so `cache_score` can safely use `INSERT OR REPLACE`, and there is never more than one row per IP. `checked_at` is an ISO-8601 UTC timestamp compared against `ttl_hours` to decide whether a cached row still counts as fresh.

### Cache error handling

`get_score` does not catch exceptions from `client.check_ip()`. If the API call fails, that exception propagates to the caller unchanged. A failed lookup is never cached, so the next call will try the API again rather than silently remembering a failure.

Deciding what a failure means is left to the caller. The log analyser, for example, catches `AbuseIPDBError` around each lookup and shows `unknown` for that IP instead of stopping the report.

## Used by the log analyser

The SSH log analyser (`pullinglogs.py`) uses this client and cache for its `--enrich` flag:

```
python3 pullinglogs.py sample_auth.log --enrich
```

With `-e` / `--enrich`, each IP in the TOP OFFENDERS section gets an abuse score from `get_score()`. How it fits together:

- `main()` opens the SQLite connection and builds the client only when `--enrich` is given, passes both down to the report code, and closes the connection in a `finally` block. The caller owns the connection, as the cache module expects.
- `top_offenders_section()` calls `get_score()` once per IP, and only when a client and connection were passed in.
- If a lookup raises `AbuseIPDBError` (bad key, rate limit, server error), that IP shows `Score: unknown`, a warning is logged, and the rest of the report still prints.
- Repeat runs read scores from the cache, so they don't spend extra API quota.

## Running the tests

```bash
python -m pytest test_abuseipdb_client.py -v
python -m pytest test_ip_cache.py -v
```

With a coverage report for the client that lists any lines the tests do not reach:

```bash
python -m pytest test_abuseipdb_client.py --cov=abuseipdb_client --cov-report=term-missing
```

Naming the test file stops pytest from searching other folders for tests.

`test_abuseipdb_client.py` replaces `client.session.get` with a fake function, using pytest's `monkeypatch`. This lets it simulate responses a live API cannot produce on demand, such as 429 or 500, and it patches `time.sleep` so retry tests run instantly. It covers:

- a successful lookup
- invalid IPs (no request is sent)
- 401, 422 and 429 responses (raised immediately, with no retries)
- a 500 followed by a 200 (one retry, then success)
- retries running out on network failures and on 5xx responses
- an unexpected status code

`test_ip_cache.py` uses a `conn_with_cache` fixture (a fresh in-memory SQLite connection) and a `mock_client` fixture (a `MagicMock` standing in for `AbuseIPDBClient`), so no real database file or network call is involved. It covers:

- a cache miss, which calls the mocked API once
- a cache hit, which returns the same score without a second API call
- an expired cache (`ttl_hours=0`), which forces a refetch and confirms the stored score is updated

### Cache queries and repeat offenders

- `get_checked_since(conn, since)` (`ip_cache.py`): cached lookups checked at or after a given UTC datetime, newest first.
- `get_scores_for(conn, ips, min_score=0)` (`ip_cache.py`): cached scores for a list of IPs, filtered by minimum score, highest first.
- `repeat_offenders(entries, conn, min_failures=3, min_score=50)` (`pullinglogs.py`): IPs with at least `min_failures` failed logins and a cached abuse score of at least `min_score`.

Limitation: `repeat_offenders` only reports IPs that already have a cached score. An IP that was never looked up with `--enrich` will not appear.

## Project structure

```
.
├── abuseipdb_client.py        # the client and its exceptions
├── ip_cache.py                # SQLite caching layer on top of the client
├── test_abuseipdb_client.py   # mocked pytest suite for the client
├── test_ip_cache.py           # mocked pytest suite for the cache
├── .env.example               # shows the expected variable name
├── .gitignore                 # keeps .env out of the repository
└── README.md
```

## Design notes

- **One `requests.Session`.** The `Key` and `Accept` headers are set once on the session and reused for every request.
- **One place for HTTP logic.** `_request()` holds the timeout, retry and status-code handling, so adding another endpoint later means reusing it instead of copying it.
- **Retry only what can fix itself.** Timeouts and 5xx errors are often temporary. A bad key or an exhausted daily quota is not, so those raise immediately.
- **Fail before spending quota.** Validating the IP locally avoids sending requests that are certain to fail.
- **Cache-aside, not write-through.** The cache is only ever populated by a real lookup through `get_score()`, never pre-filled. This keeps the client and the cache decoupled.
- **Errors are decided by the caller.** Neither the client nor the cache hides failures. Each caller chooses what a failed lookup means for its own output.

## Limitations

- Only the `check` endpoint is implemented.
- Requests are synchronous, with no batching.
- Cache TTL is global per call, not configurable per IP, and there's no eviction. Stale rows just sit unused until overwritten.
- Rate limits depend on your AbuseIPDB plan. See the [AbuseIPDB API documentation](https://docs.abuseipdb.com/) for current limits.

## Possible next steps

- Add the `reports` and `blacklist` endpoints.
- Honour any retry-timing information the API returns on 429 responses.
- Add a `purge_expired()` helper to actually delete stale cache rows instead of just ignoring them.