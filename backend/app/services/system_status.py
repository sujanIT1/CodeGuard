"""Step 9.3c: is the AI reachable and is Docker available. Never returns keys or secrets."""
import shutil
import subprocess

import httpx

from app.services import llm_client, runner


def ollama_status(url: str, model: str, timeout: float = 3.0) -> dict:
    """Ask the local Ollama server which models it has. Never raises."""
    try:
        r = httpx.get(f"{url}/api/tags", timeout=timeout)
        r.raise_for_status()
        names = [m.get("name", "") for m in r.json().get("models", [])]
    except (httpx.HTTPError, ValueError) as e:
        return {"reachable": False, "model_present": False, "error": type(e).__name__}
    present = any(n == model or n.split(":")[0] == model for n in names)
    return {"reachable": True, "model_present": present, "models": names[:20]}


def docker_status(timeout: float = 5.0) -> dict:
    """Is the docker command installed, and does the Docker engine answer? Never raises."""
    if shutil.which("docker") is None:
        return {"installed": False, "running": False}
    try:
        done = subprocess.run(["docker", "info"], capture_output=True, timeout=timeout)
        return {"installed": True, "running": done.returncode == 0}
    except (OSError, subprocess.TimeoutExpired):
        return {"installed": True, "running": False}


def system_status() -> dict:
    try:
        s = llm_client.get_settings()
    except llm_client.LLMError as e:
        llm = {"provider": "unknown", "model": "", "ready": False, "problem": str(e)}
    else:
        llm = {"provider": s["provider"], "model": s["model"]}
        if s["provider"] == "ollama":
            llm["ollama"] = ollama_status(s["ollama_url"], s["model"])
            llm["ready"] = llm["ollama"]["reachable"] and llm["ollama"]["model_present"]
        else:
            llm["api_key_set"] = bool(s["api_key"])      # the key itself is never returned
            llm["ready"] = llm["api_key_set"]
    return {"llm": llm, "runner": {"mode": runner.mode(), "docker": docker_status()}}