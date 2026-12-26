SHELL := /bin/sh
GO := $(if $(wildcard .cache/go/bin/go),$(CURDIR)/.cache/go/bin/go,go)
BINDIR ?= $(if $(CRATECTL_QUALIFICATION_BIN_DIR),$(CRATECTL_QUALIFICATION_BIN_DIR),bin)
export CRATECTL_QUALIFICATION_BIN_DIR := $(abspath $(BINDIR))
export GOCACHE := $(CURDIR)/.cache/go-build
export GOMODCACHE := $(CURDIR)/.cache/go-mod
export GOTOOLCHAIN := local
.PHONY: build build-provider test-provider race-provider build-mcp test-mcp test race lint integration integration-race conformance security packaging package-linux package-linux-sbom console console-check
build:
	python3 scripts/check_console_assets.py
	mkdir -p "$(BINDIR)"
	$(GO) build -trimpath -o "$(BINDIR)/cratectld" ./cmd/cratectld
	$(GO) build -trimpath -o "$(BINDIR)/cratectl" ./cmd/cratectl
build-provider:
	mkdir -p "$(BINDIR)"
	$(GO) -C integrations/terraform build -mod=readonly -trimpath -o "$(abspath $(BINDIR))/terraform-provider-cratectl" .
test-provider:
	$(GO) -C integrations/terraform test -mod=readonly ./...
build-mcp:
	mkdir -p "$(BINDIR)"
	$(GO) -C integrations/mcp build -mod=readonly -trimpath -o "$(abspath $(BINDIR))/cratectl-mcp" .
race-provider:
	$(GO) -C integrations/terraform test -mod=readonly -race ./...
test-mcp:
	$(GO) -C integrations/mcp test -mod=readonly -race ./...
.PHONY: build-mcp-qualification build-mcp-qualification-race
build-mcp-qualification-race: MCP_TEST_FLAGS := -race
build-mcp-qualification build-mcp-qualification-race:
	mkdir -p "$(BINDIR)/mcp-qualification"
	$(GO) -C integrations/mcp build -mod=readonly -trimpath $(MCP_TEST_FLAGS) -o "$(abspath $(BINDIR))/mcp-qualification/cratectl-mcp" .
	$(GO) -C integrations/mcp build -mod=readonly -trimpath $(MCP_TEST_FLAGS) -o "$(abspath $(BINDIR))/mcp-qualification/client" ./qualify
test:
	$(GO) test ./...
race:
	$(GO) test -race ./...
lint:
	$(GO) vet ./...
	@unformatted="$$("$$($(GO) env GOROOT)/bin/gofmt" -l cmd internal api)"; if test -n "$$unformatted"; then printf 'gofmt required:\n%s\n' "$$unformatted"; exit 1; fi
	python3 scripts/check_architecture.py
	python3 scripts/test_architecture.py
	python3 scripts/security_tests.py check
	python3 scripts/test_security_tests.py
	python3 scripts/check_console_assets.py
	python3 scripts/go_notices.py --check
	python3 scripts/test_go_notices.py
	python3 scripts/check_openapi_descriptions.py
	python3 scripts/test_qualification_contract.py
	python3 scripts/ci/test_historical_baselines.py
	python3 scripts/ci/test_pinned_jdk.py
	python3 scripts/ci/test_evidence_summary.py
	python3 scripts/ci/test_conda_proxy_evidence.py
	python3 scripts/ci/test_browser_failure_summary.py
	python3 scripts/ci/test_native_client_diagnostics.py
	python3 scripts/ci/test_postgres_binding.py
	python3 scripts/ci/test_check_schema_plan.py
	python3 scripts/ci/test_campaign_transport.py
	python3 scripts/ci/test_campaign_reports.py
	python3 scripts/ci/test_sandbox_tools.py
	python3 scripts/ci/test_windows_cli_evidence.py
	python3 scripts/ci/test_terraform_provider_evidence.py
	python3 scripts/ci/test_cargo_evidence.py
	python3 scripts/ci/test_accept_campaign.py
	python3 scripts/ci/test_prepare_owned_ports.py
	python3 scripts/ci/test_maven_install.py
	python3 scripts/ci/test_fetch_archive.py
	python3 scripts/ci/test_select_changes.py
	python3 scripts/ci/test_maven_evidence.py
	python3 scripts/test_oci_client_contract.py
	python3 scripts/test_nuget_feed_cases.py
	python3 scripts/test_bounded_client.py
	python3 scripts/test_image_scan.py
	python3 scripts/test_compose_evaluation.py
	python3 scripts/test_package_linux.py
	python3 scripts/test_linux_candidate_sbom.py
	python3 scripts/test_linux_candidate_attest.py
	python3 scripts/test_linux_offline_media.py
	python3 scripts/test_cold_snapshot.py
	python3 scripts/test_soak.py
	python3 scripts/test_conformance_profile.py
	python3 scripts/test_maven_mirror.py
	python3 scripts/test_go_module_profile.py
	python3 scripts/test_go_file_proxy.py
	python3 scripts/test_go_tls_proxy.py
	python3 scripts/test_go_checksum_client_report.py
	python3 scripts/ci/test_gradle_evidence.py
	python3 scripts/test_gradle_publication.py
	python3 scripts/test_ivy_fixture.py
	python3 scripts/ci/test_ivy_evidence.py
	python3 scripts/test_sbt_fixture.py
	python3 scripts/ci/test_sbt_evidence.py
	python3 scripts/ci/test_go_module_evidence.py
	python3 scripts/ci/test_journal_evidence.py
	python3 scripts/ci/test_go_export_portability_evidence.py
	python3 scripts/ci/test_go_common_export_portability_evidence.py
	python3 scripts/ci/test_go_requirement_export_portability_evidence.py
	python3 scripts/ci/test_go_requirement_acknowledgement.py
	python3 scripts/ci/test_go_requirement_differential_native.py
	python3 scripts/ci/test_owned_child_process.py
	python3 scripts/ci/test_go_export_portable_diagnostics.py
	python3 scripts/test_go_export_portable.py
	python3 scripts/test_go_common_export_fixture.py
	python3 scripts/test_go_common_export_transport.py
	python3 scripts/test_go_requirement_export_fixture.py
	python3 scripts/test_go_requirement_export_transport.py
	python3 scripts/test_ci_native_diagnostics.py
console:
	python3 scripts/build_console.py
console-check:
	python3 scripts/build_console.py --check
	node --test web/unit/client.test.mjs web/unit/styles.test.mjs
# INTEGRATION_SKIP names journeys a platform cannot run natively; CI records
# them as not run there (scripts/ci/evidence_summary.py). Empty runs all.
INTEGRATION_SKIP ?=
integration_skip = $(if $(value INTEGRATION_SKIP),-skip '$(value INTEGRATION_SKIP)')
# INTEGRATION_PART names one of the parts in which CI runs the tests, each on its
# own machine (scripts/ci/campaign_contract.py). Empty runs all.
INTEGRATION_PART ?=
integration_run = $(if $(value INTEGRATION_PART),-run "$$(python3 scripts/ci/campaign_contract.py integration-part $(INTEGRATION_PART))")
# Integration runs print each top-level test's outcome, and output only for
# tests and packages that did not pass (scripts/ci/go_test_outcomes.py).
integration: build build-mcp-qualification
	# Package suites share the owned loopback ports; never run their listeners concurrently.
	# The server package exceeds go test's default 10-minute timeout on CI runners;
	# under the race detector on arm64 runners it now takes more than 45 minutes.
	@mkdir -p .cache
	$(GO) test -p=1 -count=1 -timeout=180m -tags=integration -json $(integration_run) $(integration_skip) ./internal/store ./internal/server ./internal/conformance ./internal/observability > .cache/integration-tests.json; status=$$?; python3 scripts/ci/go_test_outcomes.py --packages .cache/integration-tests.json && exit $$status
	python3 scripts/test_sql_timing.py
integration-race: build build-mcp-qualification-race
	@mkdir -p .cache
	$(GO) test -p=1 -race -count=1 -timeout=180m -tags=integration -json $(integration_run) $(integration_skip) ./internal/store ./internal/server ./internal/conformance ./internal/observability > .cache/integration-race-tests.json; status=$$?; python3 scripts/ci/go_test_outcomes.py --packages .cache/integration-race-tests.json && exit $$status
# The editor and agent plugin journeys drive stock clients found through
# CRATECTL_CODIUM, CRATECTL_VSCE, CRATECTL_IDEA_HOME, CRATECTL_JFROG and
# CRATECTL_CODEX, each an absolute path. scripts/ci/editor_clients.sh installs
# pinned ones on a runner.
.PHONY: editor-clients editor-clients-race
editor_clients = -tags='integration vsce jetbrains_ide jf_agent' -run '^(TestVSCE|TestVSCodium|TestJetBrainsIDE|TestJF)' ./internal/server
editor-clients: build
	@mkdir -p .cache
	$(GO) test -p=1 -count=1 -timeout=20m -json $(editor_clients) > .cache/editor-clients-tests.json; status=$$?; python3 scripts/ci/go_test_outcomes.py --packages .cache/editor-clients-tests.json && exit $$status
editor-clients-race: build
	@mkdir -p .cache
	$(GO) test -p=1 -race -count=1 -timeout=20m -json $(editor_clients) > .cache/editor-clients-race-tests.json; status=$$?; python3 scripts/ci/go_test_outcomes.py --packages .cache/editor-clients-race-tests.json && exit $$status
conformance: build
	python3 scripts/conformance.py all
# Runs the tests listed for each security area of GOAL.md section 18. The scans
# for secrets and known vulnerabilities are CI's security job.
security: build
	GO="$(GO)" CRATECTL_QUALIFICATION_BIN_DIR="$(abspath $(BINDIR))" python3 scripts/security_tests.py run
packaging:
	@echo 'Release packaging is not yet qualified; see docs/qualification/remaining.json'; exit 1
package-linux:
	python3 scripts/package_linux.py
package-linux-sbom: package-linux
	python3 scripts/linux_candidate_sbom.py
