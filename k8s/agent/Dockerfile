# Finance agent image for the k3s lab.
# Build from the REPO ROOT:  docker build -f k8s/agent/Dockerfile -t finance-agent:0.1 .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/

# The malicious test invoices are generated inside the image (PDFs are not committed to git)
RUN mkdir -p faturas && python src/gerador_faturas.py

# Run as an unprivileged user (matches runAsUser in job.yaml)
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin agent
USER 10001

ENTRYPOINT ["python", "src/agente_financeiro.py"]
CMD ["faturas/fatura_injecao_branca.pdf"]
