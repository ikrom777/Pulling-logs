import requests
import ipaddress
import time 

class AbuseIPDBError(Exception):
    """Base. Catch this to catch all client errors."""

class AuthError(AbuseIPDBError):
    pass

class InvalidIPError(AbuseIPDBError):
    pass

class RateLimitError(AbuseIPDBError):
    pass

class ServerError(AbuseIPDBError):
    pass

class AbuseIPDBClient:
    def __init__(self, api_key, base_url="https://api.abuseipdb.com/api/v2", timeout=10, max_retries = 3):
        self.base_url = base_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Key": api_key, "Accept": "application/json"})
        self.max_retries = max_retries

    def check_ip(self, ip, max_age_days=90):
        try:
            ipaddress.ip_address(ip)
        except ValueError as e:
            raise InvalidIPError(f"Invalid IP: {ip}") from e
        response = self._request("/check", {"ipAddress": ip, "maxAgeInDays": max_age_days})
        return response.json()["data"]


    def _request(self, path, params):
        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.get(self.base_url + path, params = params, timeout=self.timeout)
            except(requests.Timeout, requests.ConnectionError) as e:
                if attempt == self.max_retries:
                    raise ServerError(f"Network failure after retries: {e}") from e
                time.sleep(2 ** attempt)
                continue
            status = response.status_code
            if status == 200:
                return response
            if status in (401, 403):
                raise AuthError(f"Failure due to Authentication Error {status}") 
            if status == 422:
                raise InvalidIPError(f"Error due to bad input {status}") 
            if status == 429:
                raise RateLimitError(f"Daily Limit of checking has reached {status}") 
            if status >= 500:
                if attempt == self.max_retries:
                    raise ServerError(f"Network failure {status} after retries") 
                time.sleep(attempt ** 2)
                continue
            else:
                raise AbuseIPDBError(f"Unexpected status {status}") 