import hashlib
import pickle
import subprocess
import sys

import requests
import yaml


def load_settings(path):
    with open(path) as fh:
        return yaml.load(fh)  # EXPECT: unsafe-deserialization


def load_settings_safe(path):
    with open(path) as fh:
        return yaml.safe_load(fh)


def load_cache(blob):
    return pickle.loads(blob)  # EXPECT: unsafe-deserialization


def fingerprint(text):
    return hashlib.md5(text.encode()).hexdigest()  # EXPECT: weak-hash


def fingerprint_safe(text):
    return hashlib.sha256(text.encode()).hexdigest()


def fetch(url):
    return requests.get(url, verify=False)  # EXPECT: tls-verify-disabled


def fetch_safe(url):
    return requests.get(url, timeout=10)


def run_tool():
    name = sys.argv[1]
    subprocess.call("convert " + name + " out.png", shell=True)  # EXPECT: command-injection


def run_tool_safe():
    name = sys.argv[1]
    subprocess.call(["convert", name, "out.png"])


def run_code():
    snippet = input("code: ")
    exec(snippet)  # EXPECT: dangerous-eval


def parse_number(text):
    return eval("1 + 2")
