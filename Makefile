# Nöbetçi derleme ve denetim hedefleri. Bağımlılıklar vendor/ altındadır; çevrimdışı derlenir.

BINARY    := nobetci
PKG       := ./cmd/nobetci
VERSION   ?= 2.0.0
LDFLAGS   := -s -w -X main.version=$(VERSION)
DIST      := dist
TEMPLATES := ./templates
BAD       := testdata/integration/bad

export GOFLAGS := -mod=vendor

.PHONY: all build test lint cross demo clean gen-check

all: lint test build

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

test:
	go test -race ./...

lint:
	@out="$$(gofmt -l cmd internal tools)"; if [ -n "$$out" ]; then echo "gofmt gerekli:"; echo "$$out"; exit 1; fi
	go vet ./...

cross:
	@mkdir -p $(DIST)
	GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-linux-amd64 $(PKG)
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-windows-amd64.exe $(PKG)
	GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST)/$(BINARY)-darwin-arm64 $(PKG)

# Sahte, bilerek zayıf fixture'lar üzerinde yerel tarama (ağ yok).
demo: build
	./$(BINARY) scan -T $(TEMPLATES) -root $(BAD) -no-color

# Uretilen regex'lerin (tools/*.py) sablonlarla birebir ayni oldugunu dogrular.
gen-check:
	go test -count=1 ./tools/...

clean:
	rm -rf $(DIST) $(BINARY) $(BINARY).exe
