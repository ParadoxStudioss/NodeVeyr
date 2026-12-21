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

.PHONY: verify-stage-04-local
# No FiveM client or manual operator interaction is required by this target.
verify-stage-04-local:
	npm ci --ignore-scripts --no-audit
	npm run check:pins
	node packages/contracts/generate.mjs --check
	npm run typecheck
	npm test
	test "$$(go env GOVERSION)" = go1.26.12
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	go test -race ./...
	lua5.4 tests/stage-04-bridge.lua
	npm run build
	node tests/stage-04-browser.mjs
	node release/check-source.mjs

.PHONY: verify-stage-05-foundation-local
# Stage 5 subpackage only; does not qualify the full updater.
verify-stage-05-foundation-local:
	go test -race ./internal/updater
	node --test tests/update-manifest.test.mjs

.PHONY: verify-stage-05-local
# Automated qualification only; no human client or manual operator action.
verify-stage-05-local:
	$(MAKE) verify-stage-04-local
	node --test tests/update-manifest.test.mjs tests/stage-05-trust.test.mjs
	go test -race -v ./internal/updater

.PHONY: verify-stage-06-local verify-stage-06-provider
verify-stage-06-local:
	bash -n installer/install.sh tests/stage-06-provider.sh
	node --test tests/stage-06-egg.test.mjs tests/stage-05-trust.test.mjs
	test "$$(go env GOVERSION)" = go1.26.12
	go test -race ./cmd/nodeveyr ./internal/updater ./internal/core ./internal/fxserver
	node release/check-source.mjs
verify-stage-06-provider: verify-stage-06-local
	bash tests/stage-06-provider.sh

.PHONY: verify-stage-07-local
# Stage 19 executes this exact pinned automated qualification; no human clients.
verify-stage-07-local:
	$(MAKE) verify-stage-04-local
	node --test tests/stage-07-moderation.test.mjs tests/guard.test.mjs
	go test -race ./cmd/nodeveyr ./internal/fxserver ./internal/core ./internal/updater
	node release/check-source.mjs

.PHONY: verify-stage-08-local
verify-stage-08-local:
	$(MAKE) verify-stage-07-local
	node --test tests/stage-08-community.test.mjs
	node tests/stage-08-browser.mjs
	node release/check-source.mjs

.PHONY: verify-stage-09-discovery-local
# First Stage 9 checkpoint only; does not qualify G09.01 or later work packages.
verify-stage-09-discovery-local:
	$(MAKE) verify-stage-08-local
	go test -race ./internal/fxserver -run 'TestFramework'
	lua5.4 tests/stage-04-bridge.lua
	node release/check-source.mjs

.PHONY: verify-stage-09-local
# Run on the pinned build runner; framework/provider qualification remains Stage 19.
verify-stage-09-local:
	$(MAKE) verify-stage-09-discovery-local
	go test -race ./internal/fxserver ./internal/core ./cmd/nodeveyr -run 'Test(World|Network|Framework)'
	node --test tests/stage-09-alerts.test.mjs
	node tests/stage-09-browser.mjs
	node release/check-source.mjs

.PHONY: verify-stage-10-local
# Pinned automated qualification, with no human gameplay requirement.
verify-stage-10-local:
	$(MAKE) verify-stage-09-local
	go test -race ./internal/fxserver ./internal/core ./cmd/nodeveyr ./internal/updater
	lua5.4 tests/stage-10-server.lua
	lua5.4 tests/stage-10-client.lua
	lua5.4 tests/stage-10-gameplay.lua
	lua5.4 tests/stage-10-gameplay-client.lua
	node --test tests/stage-10-admin.test.mjs
	node release/build-nui.mjs out/nui
	NV_NUI_ROOT=out/nui node tests/stage-10-browser.mjs
	node release/check-source.mjs

.PHONY: verify-stage-11-metrics-local
verify-stage-11-metrics-local:
	go test -race ./internal/fxserver -run TestTelemetry

.PHONY: verify-stage-11-local
verify-stage-11-local:
	$(MAKE) verify-stage-10-local
	go test -race ./internal/fxserver ./internal/core ./cmd/nodeveyr ./internal/updater
	node --test tests/guard.test.mjs
	node release/check-source.mjs

.PHONY: verify-stage-12-local
# Pinned automated verification. Real provider qualification remains mandatory Stage 19.
verify-stage-12-local:
	$(MAKE) verify-stage-11-local
	NODEVEYR_VAULT_TEST_ROOT=$(CURDIR) go test -race ./internal/vault ./internal/fxserver ./internal/core ./internal/updater ./cmd/nodeveyr
	node --test tests/stage-12-vault.test.mjs
	node release/check-source.mjs

.PHONY: verify-stage-13-studio-local
# Local Studio verification; real provider/runtime and browser gates remain mandatory.
verify-stage-13-studio-local:
	test "$$(go env GOVERSION)" = go1.26.12
	NODEVEYR_VAULT_TEST_ROOT="$(CURDIR)" go test -race ./internal/studio ./cmd/nodeveyr ./internal/core ./internal/fxserver ./internal/vault
	node --test tests/stage-13-studio.test.mjs tests/guard.test.mjs
	npm run typecheck
	node release/check-source.mjs

.PHONY: verify-stage-14-intelligence-local
# Local fixture qualification only; actual provider/browser qualification D14 remains open.
verify-stage-14-intelligence-local:
	test "$$(go env GOVERSION)" = go1.26.12
	NODEVEYR_VAULT_TEST_ROOT="$(CURDIR)" go test -race ./internal/intelligence ./cmd/nodeveyr ./internal/core ./internal/fxserver ./internal/studio ./internal/vault
	node --test tests/stage-14-intelligence.test.mjs tests/guard.test.mjs
	npm run typecheck
	node release/check-source.mjs

.PHONY: verify-stage-15-cluster-local
# Cluster fixture qualification only; actual packaged multi-node/browser qualification D15 remains open.
verify-stage-15-cluster-local:
	test "$$(go env GOVERSION)" = go1.26.12
	NODEVEYR_VAULT_TEST_ROOT="$(CURDIR)" go test -race ./internal/cluster ./cmd/nodeveyr ./internal/core ./internal/fxserver ./internal/intelligence ./internal/studio ./internal/vault
	node --test tests/stage-15-cluster.test.mjs tests/guard.test.mjs
	npm run typecheck
	node release/check-source.mjs

.PHONY: verify-stage-16-connect-local
# Pinned local fixture qualification; real packaged, provider and peer tests remain mandatory.
verify-stage-16-connect-local:
	test "$$(go env GOVERSION)" = go1.26.12
	NODEVEYR_CONNECT_TEST_ROOT="$(CURDIR)" NODEVEYR_VAULT_TEST_ROOT="$(CURDIR)" go test -race ./internal/connect ./internal/cluster ./cmd/nodeveyr ./internal/core ./internal/fxserver ./internal/intelligence ./internal/studio ./internal/vault
	node release/generate-connect-sdk.mjs --check
	node --test tests/stage-16-connect.test.mjs tests/guard.test.mjs
	npm run typecheck
	node release/check-source.mjs

.PHONY: verify-stage-17-fixtures
# Local synthetic NUI controller fixture; not exact production web/CEF qualification.
verify-stage-17-fixtures:
	node --experimental-transform-types --disable-warning=ExperimentalWarning --test tests/stage-17-interaction.test.mjs
	node --check game/nodeveyr_admin/ui/app.js
	node release/check-source.mjs
	python3 tests/stage-17-nui-browser.py

.PHONY: verify-stage-18-fixtures
verify-stage-18-fixtures:
	node --test tests/stage-18-release.test.mjs tests/update-manifest.test.mjs tests/stage-05-trust.test.mjs tests/stage-06-egg.test.mjs
	node release/generate-connect-sdk.mjs --check
	node release/check-source.mjs
	bash -n release/build-linux.sh release/reproduce-linux.sh installer/install.sh tests/stage-06-provider.sh

.PHONY: stage-18-preflight
# Read-only offline prerequisite report; exit 2 if not available. Never certifies a release.
stage-18-preflight:
	node release/stage18-preflight.mjs
