# syntax=docker/dockerfile:1

FROM golang:1.22-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/k8s-preflight ./cmd/k8s-preflight

# Distroless static nonroot image: zero shell, UID 65532, OpenShift restricted-v2 compatible
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/k8s-preflight /usr/local/bin/k8s-preflight
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["/usr/local/bin/k8s-preflight"]
CMD ["serve"]
