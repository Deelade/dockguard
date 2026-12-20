# Example: several build and runtime anti-patterns in one image.
FROM alpine:3.19
RUN apk add curl bash
RUN curl -fsSL https://example.com/install.sh | sh
RUN sudo chmod 777 /app && sudo chown -R app /app
ADD app.tar.gz /app/
ADD https://example.com/tool.tar.gz /tmp/
USER root
COPY app /app
EXPOSE 22 2375 8080
CMD ["/app/start"]
