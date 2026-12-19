import hashlib
import pickle

import requests
import yaml
from flask import Flask

app = Flask(__name__)


def load_session(data):
    return pickle.loads(data)  # VULN unsafe-deserialization


def load_config(text):
    return yaml.load(text)  # VULN unsafe-deserialization


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # VULN weak-hash


def fetch(url):
    return requests.get(url, verify=False)  # VULN tls-verify-disabled


def load_config_safe(text):
    return yaml.safe_load(text)  # SAFE


def checksum(data):
    return hashlib.sha256(data).hexdigest()  # SAFE


def fetch_safe(url):
    return requests.get(url, timeout=5)  # SAFE


if __name__ == "__main__":
    app.run(debug=True)  # VULN debug-mode