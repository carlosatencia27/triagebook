FROM python:3.15-slim
WORKDIR /src
COPY requirements.txt pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir --no-deps . \
    && pip uninstall -y -q pip setuptools wheel  # no hacen falta en ejecucion y traen CVEs
RUN useradd --create-home app
USER app
WORKDIR /work
ENTRYPOINT ["triagebook"]
