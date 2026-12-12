# Imagen para medir el gate en Linux (ADR-0011, punto 6). Se corre con los límites del contenedor
# de la evaluación (--cpus 2 --memory 4g). El contexto lo arma el README: la rueda de basalto, sus
# dependencias con los hashes de uv.lock, medir.py y el manifiesto.
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
COPY *.whl /tmp/
RUN pip install --no-cache-dir --no-deps /tmp/*.whl \
    && python -c "from basalto import binarios; binarios.opengrep(); binarios.gitleaks()"
COPY medir.py manifiesto.yaml /medicion/
WORKDIR /medicion
# El commit de basalto del que salió la rueda, para el entorno de la medición.
ARG BASALTO_COMMIT
ENV BASALTO_COMMIT=$BASALTO_COMMIT
