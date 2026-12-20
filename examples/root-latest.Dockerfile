# Example: single-stage image that runs as root on a moving base tag.
FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
COPY app.py /app/app.py
EXPOSE 8000
CMD ["python3", "/app/app.py"]
