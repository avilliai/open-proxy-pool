FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py pyproject.toml .env.example ./
COPY app ./app

ENV HOST=0.0.0.0 PORT=8088 PYTHONUNBUFFERED=1
EXPOSE 8088
CMD ["python", "main.py"]
