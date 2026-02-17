.PHONY: build run clean

# Triggers fips-go-pqc-exp-00200: GODEBUG=tlsmlkem=0 disables ML-KEM
# (post-quantum key exchange) in TLS. This is a PQC-hostile configuration.
build:
	go build -o vault-service ./...

run:
	GODEBUG=tlsmlkem=0 go run .

clean:
	rm -f vault-service
