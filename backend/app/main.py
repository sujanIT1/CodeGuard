from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import models  # noqa: F401  (registers the tables)
from app.api.admin import router as admin_router  # 9.3a
from app.api.auth import current_user, require_admin, router as auth_router  # 9.1
from app.api.changes import router as changes_router
from app.api.dashboard import router as dashboard_router  # 8.2
from app.api.explain import router as explain_router
from app.api.llm import router as llm_router
from app.api.projects import router as projects_router
from app.api.report import router as report_router  # 8.3
from app.api.scans import router as scans_router
from app.api.upload import router as upload_router
from app.db import Base, engine, ensure_columns, get_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    ensure_columns()
    yield


app = FastAPI(title="CODEGUARD", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

LOGIN_REQUIRED = [Depends(current_user)]  # 9.2: every route below needs a valid login token

app.include_router(auth_router)  # login itself is public
app.include_router(upload_router, dependencies=LOGIN_REQUIRED)
app.include_router(projects_router, dependencies=LOGIN_REQUIRED)
app.include_router(scans_router, dependencies=LOGIN_REQUIRED)
app.include_router(llm_router, dependencies=LOGIN_REQUIRED)
app.include_router(explain_router, dependencies=LOGIN_REQUIRED)
app.include_router(changes_router, dependencies=LOGIN_REQUIRED)
app.include_router(dashboard_router, dependencies=LOGIN_REQUIRED)  # 8.2
app.include_router(report_router, dependencies=LOGIN_REQUIRED)  # 8.3
app.include_router(admin_router, dependencies=[Depends(require_admin)])  # 9.3a: administrators only


@app.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok"}