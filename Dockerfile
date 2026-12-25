FROM python:3.12-slim
# Zero third-party dependencies: nothing to pip install, air-gap friendly.
WORKDIR /app
COPY aadis/ ./aadis/
RUN useradd -r -u 10001 aadis && mkdir -p /data && chown aadis /data
USER 10001
ENV AADIS_DB=/data/aadis.db PYTHONUNBUFFERED=1
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8787/health',timeout=4)"
ENTRYPOINT ["python3", "-m", "aadis", "serve", "--host", "0.0.0.0", "--port", "8787"]
