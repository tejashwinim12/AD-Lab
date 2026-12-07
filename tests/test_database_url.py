from backend.database import normalize_database_url


def test_postgres_urls_use_the_bundled_psycopg2_driver():
    assert normalize_database_url("postgresql://u:p@db:5432/adlab") == "postgresql+psycopg2://u:p@db:5432/adlab"
    assert normalize_database_url("postgres://u:p@db/adlab") == "postgresql+psycopg2://u:p@db/adlab"


def test_explicit_driver_and_sqlite_are_left_alone():
    assert normalize_database_url("postgresql+psycopg://u@db/x") == "postgresql+psycopg://u@db/x"
    assert normalize_database_url("sqlite:///./adlab.db") == "sqlite:///./adlab.db"
