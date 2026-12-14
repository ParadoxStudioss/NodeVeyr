SHELL := /bin/bash
STAGE ?= 1
MODE ?= local

.PHONY: check build verify-stage browser browser-live
check:
	npm ci --ignore-scripts --no-audit
	npm run check:pins
	node packages/contracts/generate.mjs --check
	npm run typecheck
	npm test
	test "$$(go env GOVERSION)" = go1.26.12
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	go test ./...
	npm audit --omit=dev --audit-level=moderate
	node release/lint-evidence.mjs evidence/NodeVeyr/stage-01/manifest.json
	node release/check-source.mjs

build:
	bash release/build-linux.sh
	node tests/package-boundaries.mjs out/stage-01

browser:
	npm run build
	node tests/shell-browser.mjs

browser-live:
	node tests/shell-browser.mjs --live

verify-stage:
	test "$(STAGE)" = 1
	case "$(MODE)" in local|live) ;; *) echo "Use MODE=local or MODE=live"; exit 1 ;; esac
	$(MAKE) check
	$(MAKE) build
	$(MAKE) browser
	@if [ "$(MODE)" = "live" ]; then \
	  bash tests/stage-01-linux.sh; \
	  status=$$?; if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	else \
	  echo "Live evidence required: G01.01 independent Linux exports, G01.02 packaged runtime, G01.04 live browser captures"; \
	fi
