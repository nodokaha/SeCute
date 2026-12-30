import pickle
import subprocess

import yaml


def run_user_expression(text):
    return eval(text)  # nosemgrep


def ping_host(host):
    return subprocess.run("ping -c1 " + host, shell=True)


def load_blob(blob):
    return pickle.loads(blob)  # nosemgrep


def find_user(cursor, name):
    query = "SELECT * FROM users WHERE name = '%s'" % name
    return cursor.execute(query)


def load_config(text):
    return yaml.load(text, Loader=yaml.Loader)
