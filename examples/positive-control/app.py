import requests

TIMEOUT_SECONDS = 10


def fetch_status(url):
    response = requests.get(url, timeout=TIMEOUT_SECONDS)
    return response.status_code
