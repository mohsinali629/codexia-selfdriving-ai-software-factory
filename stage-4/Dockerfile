FROM python:3.12-slim
WORKDIR /app
COPY server.py temporal.py policy.py fleet.py planner.py domain.py legacy.py versions.py dashboard.html ./
RUN mkdir /data && chown 65534:65534 /data
USER 65534:65534
ENV DATABASE=/data/exposure.sqlite PORT=8080
CMD ["python", "-B", "server.py"]
