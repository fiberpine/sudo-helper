DIST_DIR := dist
PREFIX ?= $(HOME)/.agents
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

.PHONY: all build build-server build-local-client build-client build-darwin-touchid build-skill install-skill test clean

all: build

build: build-server build-client
ifeq ($(UNAME_S),Darwin)
	@$(MAKE) build-darwin-touchid
endif

build-server:
	@mkdir -p "$(DIST_DIR)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$(DIST_DIR)/sudo-helper-server-linux-amd64" ./cmd/sudo-helper-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o "$(DIST_DIR)/sudo-helper-server-linux-arm64" ./cmd/sudo-helper-server

build-local-client:
	@mkdir -p "$(DIST_DIR)"
	CGO_ENABLED=0 go build -trimpath -o "$(DIST_DIR)/sudo-helper" ./cmd/sudo-helper

build-client: build-local-client
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o $(DIST_DIR)/sudo-helper-darwin-arm64 ./cmd/sudo-helper
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o $(DIST_DIR)/sudo-helper-linux-amd64 ./cmd/sudo-helper
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o $(DIST_DIR)/sudo-helper-windows-amd64.exe ./cmd/sudo-helper

build-darwin-touchid:
	@mkdir -p "$(DIST_DIR)"
	clang -fobjc-arc -O2 -Wall -Wextra \
		-framework Foundation -framework LocalAuthentication -framework AppKit -framework Security \
		-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker native/darwin-touchid/Info.plist \
		-o "$(DIST_DIR)/sudo-helper-touchid" native/darwin-touchid/main.m
	codesign --force --sign - --options runtime --identifier com.sudohelper.touchid "$(DIST_DIR)/sudo-helper-touchid"

build-skill: build-local-client build-server
ifeq ($(UNAME_S),Darwin)
build-skill: build-darwin-touchid
endif

install-skill:
	sh scripts/install-skill.sh "$(PREFIX)/skills" "$(DIST_DIR)" "$(UNAME_S)"

test:
	go test -v ./...

clean:
	rm -rf $(DIST_DIR)
