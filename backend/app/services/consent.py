"""Step 6.2: no code leaves the machine unless the user has agreed on screen."""
from fastapi import HTTPException

from app.services.llm_client import LLMError, get_settings


def llm_info() -> dict:
    """What the consent screen shows: where the code would be sent."""
    try:
        s = get_settings()
    except LLMError as e:
        return {"configured": False, "error": str(e)}
    external = s["provider"] == "anthropic"
    return {
        "configured": bool(s["api_key"]) if external else True,
        "provider": s["provider"],
        "model": s["model"],
        "sends_code_off_device": external,
    }


def require_consent(consent: bool) -> None:
    """Call this at the start of every endpoint that sends code to an LLM."""
    if consent is not True:
        raise HTTPException(status_code=403, detail="User consent is required before code is sent to an LLM")