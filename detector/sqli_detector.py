import argparse
import json
import logging
import os
import re
import time
from typing import Dict, List, Tuple

import requests

LOG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'logs'))
DETECTOR_LOG = os.path.join(LOG_DIR, 'detector.log')
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
    handlers=[
        logging.FileHandler(DETECTOR_LOG),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("sqli-detector")

# Payload sets for different vectors
BOOLEAN_LOGIN = [
    ("' OR '1'='1", "any"),
    ("' OR 1=1 -- ", "any"),
]

BOOLEAN_SEARCH = [
    "%' OR '1'='1' -- ",
    "%' OR 1=1 -- ",
]

ERROR_BASED = [
    "' ORDER BY 9999 -- ",
    "' || (SELECT 1/0) || '",  # may raise error in some DBs
]

SLEEP_HINTS = [
    ("'", 0.1),  # control
]

ERROR_PATTERNS = re.compile(
    r"(SQL syntax|SQLite\s+error|near\s+\"|unterminated|OperationalError|Warning:|Exception)",
    re.IGNORECASE,
)


class Detector:
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session()

    def _post(self, path: str, data: Dict[str, str]) -> Tuple[int, str, float]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        start = time.time()
        resp = self.session.post(url, data=data, timeout=self.timeout)
        elapsed = (time.time() - start) * 1000
        return resp.status_code, resp.text, elapsed

    def _post_json(self, path: str, data: Dict[str, str]):
        return self._post(path, data)

    def test_vuln_login_boolean(self) -> List[Dict]:
        results = []
        for payload, _ in BOOLEAN_LOGIN:
            status, body, ms = self._post('vuln/login', {"username": payload, "password": "x"})
            is_success_banner = "Login successful (vulnerable)!" in body
            has_error = ERROR_PATTERNS.search(body) is not None
            result = {
                "vector": "vuln_login_boolean",
                "payload": payload,
                "status": status,
                "elapsed_ms": ms,
                "success_banner": is_success_banner,
                "error_based": has_error,
            }
            logger.info(json.dumps(result))
            results.append(result)
        return results

    def test_secure_login_boolean(self) -> List[Dict]:
        results = []
        for payload, _ in BOOLEAN_LOGIN:
            status, body, ms = self._post('secure/login', {"username": payload, "password": "x"})
            is_success_banner = "Login successful (secure)!" in body
            has_error = ERROR_PATTERNS.search(body) is not None
            result = {
                "vector": "secure_login_boolean",
                "payload": payload,
                "status": status,
                "elapsed_ms": ms,
                "success_banner": is_success_banner,
                "error_based": has_error,
            }
            logger.info(json.dumps(result))
            results.append(result)
        return results

    def test_vuln_search_boolean(self) -> List[Dict]:
        results = []
        for payload in BOOLEAN_SEARCH:
            status, body, ms = self._post('vuln/search', {"q": payload})
            has_error = ERROR_PATTERNS.search(body) is not None
            expanded_results = body.count('<tr>') - 1 if '<table' in body else 0
            result = {
                "vector": "vuln_search_boolean",
                "payload": payload,
                "status": status,
                "elapsed_ms": ms,
                "error_based": has_error,
                "rows_rendered": max(expanded_results, 0)
            }
            logger.info(json.dumps(result))
            results.append(result)
        return results

    def test_secure_search_boolean(self) -> List[Dict]:
        results = []
        for payload in BOOLEAN_SEARCH:
            status, body, ms = self._post('secure/search', {"q": payload})
            has_error = ERROR_PATTERNS.search(body) is not None
            expanded_results = body.count('<tr>') - 1 if '<table' in body else 0
            result = {
                "vector": "secure_search_boolean",
                "payload": payload,
                "status": status,
                "elapsed_ms": ms,
                "error_based": has_error,
                "rows_rendered": max(expanded_results, 0)
            }
            logger.info(json.dumps(result))
            results.append(result)
        return results

    def run_all(self) -> List[Dict]:
        summary = []
        summary.extend(self.test_vuln_login_boolean())
        summary.extend(self.test_secure_login_boolean())
        summary.extend(self.test_vuln_search_boolean())
        summary.extend(self.test_secure_search_boolean())
        return summary


def main():
    parser = argparse.ArgumentParser(description="SQLi Detector")
    parser.add_argument('--target', required=True, help='Base URL of the application, e.g. http://127.0.0.1:5000')
    parser.add_argument('--timeout', type=float, default=5.0, help='Request timeout in seconds')
    parser.add_argument('--json-out', help='Optional JSON output file for results')
    args = parser.parse_args()

    det = Detector(args.target, args.timeout)
    try:
        results = det.run_all()
        logger.info("Completed tests. Total results=%d", len(results))
        if args.json_out:
            with open(args.json_out, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2)
        # Print tiny summary to stdout
        print(json.dumps(results, indent=2))
    except Exception as e:
        logger.exception("Detector run failed")
        raise


if __name__ == '__main__':
    main()