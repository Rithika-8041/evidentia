FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
RUN useradd --create-home evidentia && mkdir model_store && chown evidentia model_store
USER evidentia
# Train the detection model while building, so a restarted server is ready at once.
RUN python -c "from app.detection import ml_detector; ml_detector.load()"
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
