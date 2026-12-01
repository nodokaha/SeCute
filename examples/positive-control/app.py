"""Benign part of the positive-control sample.

This file is intentionally ordinary: it gives the scanners a small,
realistic codebase around the planted items in leaked_config.py and
requirements.txt. It contains no credentials and does nothing when
imported.
"""
import requests

TIMEOUT_SECONDS = 10


def fetch_status(url):
    """Return the HTTP status code for a URL (sample code, unused)."""
    response = requests.get(url, timeout=TIMEOUT_SECONDS)
    return response.status_code
