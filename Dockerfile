FROM python:3.15-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt bandit

COPY app.py .

ENV DEBUG_METRICS=1
EXPOSE 5000

CMD ["python", "app.py"]