from app.api.changes import router as changes_router
from app.api.dashboard import router as dashboard_router  # 8.2
from app.api.explain import router as explain_router
from app.api.llm import router as llm_router
from app.api.report import router as report_router  # 8.3
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import models  # noqa: F401  (registers the tables)
from app.api.projects import router as projects_router
from app.api.scans import router as scans_router
from app.api.upload import router as upload_router
from app.db import Base, engine, get_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="CODEGUARD", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(upload_router)
app.include_router(projects_router)
app.include_router(scans_router)
app.include_router(llm_router)
app.include_router(explain_router)
app.include_router(changes_router)
app.include_router(dashboard_router)  # 8.2
app.include_router(report_router)  # 8.3


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok"}