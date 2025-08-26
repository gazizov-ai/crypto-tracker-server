FROM golang:1.22-alpine AS builder
WORKDIR /app
RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/cryptoserver .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/cryptoserver /usr/local/bin/cryptoserver

ENV PORT=8080
EXPOSE 8080

ENV PRICE_CURRENCY=usd \
    COINGECKO_BASE_URL=https://api.coingecko.com/api/v3

CMD ["cryptoserver"]
