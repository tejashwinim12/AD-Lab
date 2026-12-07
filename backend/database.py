import os

from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise ValueError("DATABASE_URL is not set in .env")


def normalize_database_url(url):
    """
    SQLAlchemy 2.1 changed the default PostgreSQL driver for "postgresql://"
    from psycopg2 to psycopg 3. This project ships psycopg2-binary, so name it.
    """
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg2://" + url[len(prefix):]
    return url


DATABASE_URL = normalize_database_url(DATABASE_URL)

# SQLite (e.g. DATABASE_URL=sqlite:///./adlab.db) is used from several
# FastAPI worker threads, so allow connections across threads.
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()