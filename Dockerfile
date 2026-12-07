# One image for both the backend (FastAPI) and the dashboard (Streamlit);
# docker-compose.yml chooses which one each container runs.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY backend ./backend
COPY frontend ./frontend
COPY data ./data
COPY .streamlit ./.streamlit

# run as a normal user, not root
RUN useradd --create-home --uid 1000 app && chown -R app:app /app/data
USER app

EXPOSE 8000 8501

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
