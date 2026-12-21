from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

DATABASE_URL = "sqlite:///./codeguard.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_columns(bind=engine) -> None:
    """Tiny migration: add columns newer code needs to tables an older database already has.

    create_all() only creates missing tables, never missing columns, so an existing
    codeguard.db would otherwise crash after an update. Safe to run any number of times.
    """
    tables = inspect(bind).get_table_names()
    if "projects" in tables:
        columns = {c["name"] for c in inspect(bind).get_columns("projects")}
        if "owner_id" not in columns:
            with bind.begin() as conn:
                conn.execute(text("ALTER TABLE projects ADD COLUMN owner_id INTEGER REFERENCES users(id)"))