from fastapi import APIRouter

from app.services.consent import llm_info

router = APIRouter(prefix="/llm", tags=["llm"])


@router.get("/info")
def info():
    return llm_info()