"""Step 7.4: run pytest on a project copy with no network and CPU, memory and time limits.

Docker is used when it is installed (set CODEGUARD_RUNNER=auto|docker|local to override).
The local fallback only limits CPU and time. It is NOT a sandbox, and the result says so.
"""
import os
import re
import resource
import shutil
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

IMAGE = "codeguard-runner"
LIMITS = {"cpus": "1", "memory": "512m", "pids": "128", "timeout": 60}


@dataclass
class RunResult:
    exit_code: int
    passed: int = 0
    failed: int = 0
    errors: int = 0
    skipped: int = 0
    timed_out: bool = False
    isolation: str = "docker"
    output: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def docker_command(workdir: Path, pytest_args: list[str], name: str) -> list[str]:
    return ["docker", "run", "--rm", "--name", name,
            "--network", "none",
            "--cpus", LIMITS["cpus"],
            "--memory", LIMITS["memory"], "--memory-swap", LIMITS["memory"],
            "--pids-limit", LIMITS["pids"],
            "--read-only", "--tmpfs", "/tmp",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-v", f"{Path(workdir).resolve()}:/work:ro", IMAGE,
            "python", "-m", "pytest", "-q", "-p", "no:cacheprovider", *pytest_args]


def parse_summary(text: str) -> dict:
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    last = text.strip().splitlines()[-1] if text.strip() else ""
    for n, word in re.findall(r"(\d+) (passed|failed|errors?|skipped)", last):
        counts["errors" if word.startswith("error") else word] = int(n)
    return counts


def mode() -> str:
    choice = os.environ.get("CODEGUARD_RUNNER", "auto")
    if choice == "auto":
        return "docker" if shutil.which("docker") else "local"
    return choice


def _limit_resources(timeout: int):
    def apply():
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout))
        except (ValueError, OSError):
            pass
        if sys.platform.startswith("linux"):  # memory limit is not reliable on macOS
            try:
                resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
            except (ValueError, OSError):
                pass
    return apply


def run_pytest(workdir: Path, pytest_args: list[str], timeout: int | None = None) -> RunResult:
    timeout = timeout or LIMITS["timeout"]
    name = f"codeguard-{uuid.uuid4().hex[:8]}"
    if mode() == "docker":
        cmd, kwargs, isolation = docker_command(workdir, pytest_args, name), {}, "docker"
    else:
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *pytest_args]
        kwargs = {"cwd": workdir, "preexec_fn": _limit_resources(timeout),
                  "env": {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"}}
        isolation = "local (NOT sandboxed: no network isolation)"
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        if isolation == "docker":
            subprocess.run(["docker", "kill", name], capture_output=True)
        return RunResult(exit_code=-1, timed_out=True, isolation=isolation)
    return RunResult(exit_code=p.returncode, isolation=isolation,
                     output=(p.stdout + p.stderr)[-2000:], **parse_summary(p.stdout))