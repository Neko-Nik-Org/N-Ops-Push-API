# Each command line below a target must start with a Tab.

MODULE := github.com/Neko-Nik-Org/N-Ops-Push-API
BIN    := bin

.PHONY: tools gen deps build test run keys docker clean

## tools: install the two protoc plugins (protoc itself comes from your OS package manager)
tools:
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest

## gen: generate Go code from proto/ into gen/
gen:
	protoc -I proto \
		--go_out=. --go_opt=module=$(MODULE) \
		--go-grpc_out=. --go-grpc_opt=module=$(MODULE) \
		nops/push/v1/push.proto

## deps: generate, then resolve all module versions and write go.sum (run once, commit go.sum)
deps: gen
	go mod tidy

## build: both binaries into bin/
build: gen
	go build -trimpath -o $(BIN)/nops-push ./cmd/nops-push
	go build -trimpath -o $(BIN)/nops-pushctl ./cmd/nops-pushctl

## test: all tests with the race detector (internal/store needs POSTGRES_TEST_DSN, else it's skipped)
test: gen
	go test -race ./...

## run: build and start with the settings from .env
run: build
	set -a; . ./.env; set +a; ./$(BIN)/nops-push

## keys: create test signer and device keys in keys/
keys: build
	./$(BIN)/nops-pushctl keygen -dir keys

## docker: build the container image
docker:
	docker build -t nops-push:latest .

clean:
	rm -rf $(BIN) gen
