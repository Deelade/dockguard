# Example: literal secrets and sensitive files baked into image layers.
FROM python:3.12-slim
ENV DATABASE_PASSWORD=hunter2-prod-password
ARG GITHUB_TOKEN=example-literal-token-value
ENV APP_MODE=production
ENV API_TOKEN=${RUNTIME_TOKEN}
COPY --chown=1000:1000 id_rsa /home/app/.ssh/id_rsa
COPY --chown=1000:1000 .env /app/.env
COPY --chown=1000:1000 credentials.json /app/credentials.json
USER 1000
EXPOSE 5000
HEALTHCHECK CMD ["true"]
