# Triggers fips-go-pqc-exp-00500: GOEXPERIMENT=boringcrypto is a deprecated
# approach to FIPS compliance. Go 1.24+ provides native FIPS 140-3 support
# via GODEBUG=fips140=on instead.
FROM golang:1.21

ENV GOEXPERIMENT=boringcrypto

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -o /vault-service .

EXPOSE 8443
CMD ["/vault-service"]
