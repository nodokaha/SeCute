"""PLANTED POSITIVE CONTROL -- INTENTIONALLY UNSAFE CODE.

Every pattern in this file is a textbook example that SAST rules are
expected to flag (see README.md). The code is never executed by the
sample or the tests; it exists only to be scanned. Do not copy any of
it into a real application.
"""
import pickle
import subprocess

import yaml


# SHOULD BE FLAGGED: evaluating untrusted input as code.
def run_user_expression(text):
    return eval(text)  # nosemgrep


# SHOULD BE FLAGGED: executing a shell command built from input.
def ping_host(host):
    return subprocess.run("ping -c1 " + host, shell=True)


# SHOULD BE FLAGGED: deserializing untrusted data with pickle.
def load_blob(blob):
    return pickle.loads(blob)  # nosemgrep


# SHOULD BE FLAGGED: building SQL by string formatting.
def find_user(cursor, name):
    query = "SELECT * FROM users WHERE name = '%s'" % name
    return cursor.execute(query)


# SHOULD BE FLAGGED: yaml.load with the unsafe Loader.
def load_config(text):
    return yaml.load(text, Loader=yaml.Loader)
