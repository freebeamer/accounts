FROM golang:1.26-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o /out/freebeamer-accounts ./cmd/freebeamer-accounts

FROM alpine:3.22

WORKDIR /app

RUN apk add --no-cache ca-certificates && adduser -D -H -u 10001 accounts

COPY --from=build /out/freebeamer-accounts /app/freebeamer-accounts

USER accounts
EXPOSE 8080

ENTRYPOINT ["/app/freebeamer-accounts"]
CMD ["serve", "--addr", ":8080", "--trust-proxy"]
