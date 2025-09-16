# syntax=docker/dockerfile:1

FROM golang:1.22 AS builder
WORKDIR /src

# Copy module files first
COPY go.mod ./

# Copy the rest of the source
COPY . .

# Resolve and cache dependencies based on imports
RUN --mount=type=cache,target=/go/pkg/mod go mod tidy

# Build static binary
RUN --mount=type=cache,target=/go/pkg/mod CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/app ./main.go

# Runtime image with CA certificates
FROM gcr.io/distroless/base-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/app /app/app
USER nonroot:nonroot
ENV AMQP_URL=amqps://aviation-notifications.service.metoffice.gov.uk
ENV AMQP_USERNAME=subscriber
ENV AMQP_PASSWORD=PUBLICACCESS
ENV HEALTH_PORT=8080
# Redirector configuration
ENV REDIRECT_BASE_URL=
ENV APIM_SUBSCRIPTION_KEY=
ENV APIM_SUBSCRIPTION_PARAM=subscription-key
# OAuth 2.0 configuration
ENV OAUTH_CLIENT_ID=
ENV OAUTH_CLIENT_SECRET=
ENV OAUTH_TOKEN_URL=
ENV OAUTH_SCOPE=default
# Email configuration (set if you want emails)
# ENV SMTP_HOST=
# ENV SMTP_PORT=587
# ENV SMTP_USERNAME=
# ENV SMTP_PASSWORD=
# ENV MAIL_FROM=
# ENV MAIL_TO=
# ENV MAIL_SUBJECT_PREFIX=
# AMQP_CLIENT_ID must be provided at runtime
# AMQP_TOPICS can be comma-separated; default is deterministic
ENTRYPOINT ["/app/app"]