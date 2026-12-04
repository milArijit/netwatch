FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY collector.py config.yml ./
EXPOSE 9101
USER nobody
CMD ["python", "collector.py", "--config", "/app/config.yml"]
