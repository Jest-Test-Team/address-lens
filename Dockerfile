# Build a static binary, then run it on a minimal image with no shell.
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /address-lens ./cmd/address-lens

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /address-lens /address-lens
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/address-lens"]
