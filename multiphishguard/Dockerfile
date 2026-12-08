FROM python:3.11-slim

WORKDIR /app

# System deps for python-magic, dns
RUN apt-get update && apt-get install -y \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p data/faiss_store data/adversarial

EXPOSE 8000

CMD ["python", "main.py"]
