FROM python:3.12-alpine
RUN apk add --no-cache git
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY python ./python
ENV PYTHONPATH=/app/python PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "-m", "gitbills", "mcp"]
