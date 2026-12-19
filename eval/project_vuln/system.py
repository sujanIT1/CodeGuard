import os
import subprocess


def ping(host):
    os.system("ping -c 1 " + host)  # VULN command-injection
    subprocess.run(f"nslookup {host}", shell=True)  # VULN command-injection


def run_user_code(expression):
    return eval("2 * " + expression)  # VULN dangerous-eval


def list_files():
    os.system("ls -l")  # SAFE
    subprocess.run(["ls", "-l"])  # SAFE
    return eval("1 + 1")  # SAFE