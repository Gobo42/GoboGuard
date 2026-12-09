export GOCACHE := /build/cache
export GOMODCACHE := /build/mod
export GOTMPDIR := /build/tmp
export TMPDIR := /build/tmp
export GOTOOLCHAIN := go1.26.11
export PYTHONPYCACHEPREFIX := /build/goboguard/pycache
export CGO_ENABLED := 0

KEY_EXCHANGE ?= classic
ifeq ($(KEY_EXCHANGE),classic)
BUILD_TAGS :=
else ifeq ($(KEY_EXCHANGE),hybrid)
BUILD_TAGS := goboguard_mlkem
else
$(error KEY_EXCHANGE must be classic or hybrid)
endif

.PHONY: all check-storage test vet package
all: check-storage
	umask 027; go build -tags="$(BUILD_TAGS)" -trimpath -buildvcs=false -o /build/goboguard/bin/goboguard-$(KEY_EXCHANGE) .

check-storage:
	@mountpoint -q /build && test -w /build || { echo "/build must be mounted and writable" >&2; exit 1; }
	@test "$$(df -Pk /build | awk 'NR==2 { print $$4 }')" -ge 1048576 || { echo "/build needs at least 1 GiB free" >&2; exit 1; }

test: check-storage
	umask 027; go test -tags="$(BUILD_TAGS)" ./...
	python3 scripts/package_test.py
	python3 scripts/quick_test.py
	python3 scripts/config_test.py
	python3 scripts/protocol_vectors.py
	python3 scripts/protocol_vectors_test.py

vet: check-storage
	umask 027; go vet -tags="$(BUILD_TAGS)" ./...

package: check-storage
	python3 scripts/package.py --key-exchange $(KEY_EXCHANGE)
