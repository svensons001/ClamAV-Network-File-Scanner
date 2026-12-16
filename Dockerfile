FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client passwd && \
    (getent group 1000 >/dev/null || groupadd --gid 1000 scanner) && \
    (getent passwd 1000 >/dev/null || useradd --uid 1000 --gid 1000 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin scanner) && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
USER 1000:1000
EXPOSE 8080
CMD ["python", "/app/app.py"]
