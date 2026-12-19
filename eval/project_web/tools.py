import os
import shlex
import subprocess

from flask import request


def ping():
    host = request.args["host"]
    os.system("ping -c 1 " + host)  # EXPECT: command-injection


def list_dir():
    path = request.args["path"]
    subprocess.run(f"ls {path}", shell=True)  # EXPECT: command-injection


def list_dir_safe():
    path = request.args["path"]
    subprocess.run(["ls", path])


def ping_quoted():
    host = shlex.quote(request.args["host"])
    os.system("ping -c 1 " + host)


def ping_list():
    host = request.args["host"]
    subprocess.run(["ping", "-c", "1", host])


def calc():
    expr = request.json["expr"]
    return eval(expr)  # EXPECT: dangerous-eval
