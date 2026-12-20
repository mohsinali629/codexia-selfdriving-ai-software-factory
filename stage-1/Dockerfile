FROM python:3.12-slim
WORKDIR /app
COPY server.py domain.py ./
RUN mkdir /data && chown 65534:65534 /data
USER 65534:65534
ENV DATABASE=/data/exposure.sqlite PORT=8080
CMD ["python", "-B", "server.py"]
