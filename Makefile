# Default release version derived from charts/sshgw/Chart.yaml appVersion
VERSION ?= $(shell sed -n 's/^appVersion:[[:space:]]*//p' charts/sshgw/Chart.yaml | tr -d '\042\047 ')
# Image URL to use all building/pushing image targets
IMG ?= ghcr.io/scclabs/sshgw:$(VERSION)
# Default data-plane proxy image injected into DefaultGatewayImage via -ldflags
GATEWAY_IMG ?= $(IMG)
# YEAR defines the year value used for substituting the YEAR placeholder in the boilerplate header.
YEAR ?= $(shell date +%Y)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt",year=$(YEAR) paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

TEST_ARGS ?=

.PHONY: test
test: manifests generate fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test $(TEST_ARGS) $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# The default setup assumes Kind is pre-installed and builds/loads the Manager Docker image locally.
# kubectl kuberc is disabled by default for test isolation; enable with:
# - KUBECTL_KUBERC=true
KIND_CLUSTER ?= sshgw-test-e2e

.PHONY: setup-test-e2e
setup-test-e2e: ## Set up a Kind cluster for e2e tests if it does not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@if $(KIND) get clusters | grep -Fxq "$(KIND_CLUSTER)"; then \
		echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation."; \
	else \
		echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
		$(KIND) create cluster --name "$(KIND_CLUSTER)"; \
	fi

.PHONY: test-e2e-fullstack
test-e2e-fullstack: manifests generate fmt vet setup-envtest ## Run full-stack control-plane + real sshgw-proxy E2E tests.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test -v $(TEST_ARGS) ./test/fullstack

.PHONY: test-e2e-cluster
test-e2e-cluster: ## Run non-destructive live-cluster E2E tests in ephemeral namespaces (set KUBECONTEXT=bz1-dev1).
	E2E_KUBECONTEXT="$(KUBECONTEXT)" go test -tags=cluster_e2e -v $(TEST_ARGS) -timeout 15m ./test/e2e/ -run TestClusterE2E

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	@status=0; \
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v || status=$$?; \
	$(MAKE) cleanup-test-e2e; \
	exit $$status

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager (and standalone sshgw-proxy when present) binaries.
	go build -trimpath -ldflags="-s -w -X github.com/scclabs/sshgw/pkg/sshgateway.DefaultGatewayImage=$(GATEWAY_IMG)" -o bin/manager ./cmd
	[ ! -d ./cmd/sshgw-proxy ] || go build -trimpath -ldflags="-s -w" -o bin/sshgw-proxy ./cmd/sshgw-proxy

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# Override BASE_IMAGE to build from another registry, e.g.
# make docker-build IMG=<img> BASE_IMAGE=docker.io/library/golang:1.26.11
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build $(if $(BASE_IMAGE),--build-arg BASE_IMAGE=$(BASE_IMAGE)) $(if $(RUNTIME_IMAGE),--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE)) $(if $(GATEWAY_IMG),--build-arg GATEWAY_IMG=$(GATEWAY_IMG)) -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	- $(CONTAINER_TOOL) buildx create --name sshgw-builder
	$(CONTAINER_TOOL) buildx use sshgw-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) $(if $(BASE_IMAGE),--build-arg BASE_IMAGE=$(BASE_IMAGE)) $(if $(RUNTIME_IMAGE),--build-arg RUNTIME_IMAGE=$(RUNTIME_IMAGE)) $(if $(GATEWAY_IMG),--build-arg GATEWAY_IMG=$(GATEWAY_IMG)) --tag ${IMG} .
	- $(CONTAINER_TOOL) buildx rm sshgw-builder

KUBECONTEXT ?=
KUBECTL_CONTEXT_ARG = $(if $(KUBECONTEXT),--context $(KUBECONTEXT))

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	@orig="$$(mktemp)"; \
	cp config/manager/kustomization.yaml "$$orig"; \
	trap 'mv -f "$$orig" config/manager/kustomization.yaml' EXIT; \
	(cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG} && \
		"$(KUSTOMIZE)" edit add patch --kind Deployment --name controller-manager \
			--patch '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--gateway-image=${IMG}"}]'); \
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" $(KUBECTL_CONTEXT_ARG) apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" $(KUBECTL_CONTEXT_ARG) delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	@orig="$$(mktemp)"; \
	cp config/manager/kustomization.yaml "$$orig"; \
	trap 'mv -f "$$orig" config/manager/kustomization.yaml' EXIT; \
	(cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG} && \
		"$(KUSTOMIZE)" edit add patch --kind Deployment --name controller-manager \
			--patch '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--gateway-image=${IMG}"}]'); \
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" $(KUBECTL_CONTEXT_ARG) apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" $(KUBECTL_CONTEXT_ARG) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.1
CONTROLLER_TOOLS_VERSION ?= v0.22.0

#ENVTEST_VERSION is the version of tools/setup-envtest, which is a module of its own:
#the controller-runtime tag v0.25.0 does not contain it, so it is pinned here.
ENVTEST_VERSION ?= v0.25.2

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

GOLANGCI_LINT_VERSION ?= v2.13.1
.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef

##@ Helm Deployment

## Helm binary to use for deploying the chart
HELM ?= helm
## Namespace to deploy the Helm release
HELM_NAMESPACE ?= sshgw-system
## Name of the Helm release
HELM_RELEASE ?= sshgw
## Path to the Helm chart directory
HELM_CHART_DIR ?= charts/sshgw
## Additional arguments to pass to helm commands
HELM_EXTRA_ARGS ?=

.PHONY: install-helm
install-helm: ## Install the latest version of Helm.
	@command -v $(HELM) >/dev/null 2>&1 || { \
		echo "Installing Helm..." && \
		curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-4 | bash; \
	}

.PHONY: helm-deploy
helm-deploy: install-helm ## Deploy manager to the K8s cluster via Helm. Specify an image with IMG.
	@IMG="$(IMG)"; \
	img_args=(); \
	if [[ "$$IMG" == *@* ]]; then \
		img_args+=(--set "manager.image.repository=$$IMG" --set "manager.image.tag="); \
	else \
		last="$${IMG##*/}"; \
		if [[ "$$last" == *:* ]]; then \
			img_args+=(--set "manager.image.repository=$${IMG%:*}" --set "manager.image.tag=$${IMG##*:}"); \
		else \
			img_args+=(--set "manager.image.repository=$$IMG"); \
		fi; \
	fi; \
	$(HELM) upgrade --install $(HELM_RELEASE) $(HELM_CHART_DIR) \
		--namespace $(HELM_NAMESPACE) \
		--create-namespace \
		"$${img_args[@]}" \
		--wait \
		--timeout 5m \
		$(HELM_EXTRA_ARGS)

.PHONY: helm-uninstall
helm-uninstall: ## Uninstall the Helm release from the K8s cluster.
	$(HELM) uninstall $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-status
helm-status: ## Show Helm release status.
	$(HELM) status $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-history
helm-history: ## Show Helm release history.
	$(HELM) history $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

.PHONY: helm-rollback
helm-rollback: ## Rollback to previous Helm release.
	$(HELM) rollback $(HELM_RELEASE) --namespace $(HELM_NAMESPACE)

## OCI registry the chart is published to; the chart lands at <HELM_OCI_REPO>/<chart name>.
HELM_OCI_REPO ?= oci://ghcr.io/scclabs/charts
## Chart and app version of the package, set by the release workflow from the tag (e.g. 0.1.0).
CHART_VERSION ?=

.PHONY: helm-lint
helm-lint: install-helm ## Lint the Helm chart and render it across default, namespaced, and optional settings.
	$(HELM) lint $(HELM_CHART_DIR)
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set gateway.namespace=gateway-other >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set gatewayClass.create=true --set metrics.tlsSecretName=metrics-tls --set prometheus.enabled=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set rbac.namespaced=true --set rbac.helpers.enabled=true --set metrics.secure=false >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set rbac.namespaced=true --set gateway.namespace=gateway-other --set metrics.enabled=false --set networkPolicy.enabled=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set rbac.helpers.enabled=true --set prometheus.enabled=true --set prometheus.gatewayMonitor.enabled=true --set networkPolicy.enabled=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set rbac.allowOutOfNamespaceSuspend=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set rbac.legacyClusterSecretRead=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set snapshot.enabled=true --set networkPolicy.enabled=true >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set snapshot.enabled=true --set snapshot.tokenReviewAuth=true --set metrics.enabled=false >/dev/null
	$(HELM) template sshgw $(HELM_CHART_DIR) --namespace $(HELM_NAMESPACE) --set metrics.enabled=false --set prometheus.enabled=true --set networkPolicy.enabled=true >/dev/null

.PHONY: verify-crd-sync
verify-crd-sync: ## Verify charts/sshgw/templates/crd matches config/crd/bases (ignoring Helm wrappers).
	@set -euo pipefail; \
	shopt -s nullglob; \
	bases=(config/crd/bases/*.yaml); \
	charts=($(HELM_CHART_DIR)/templates/crd/*.yaml); \
	if [ "$${#bases[@]}" -eq 0 ] || [ "$${#bases[@]}" -ne "$${#charts[@]}" ]; then \
		echo "CRD count mismatch: $${#bases[@]} in config/crd/bases vs $${#charts[@]} in $(HELM_CHART_DIR)/templates/crd" >&2; \
		exit 1; \
	fi; \
	for base in "$${bases[@]}"; do \
		plural="$${base#config/crd/bases/sshgw.scclabs.dev_}"; \
		plural="$${plural%.yaml}"; \
		chart="$(HELM_CHART_DIR)/templates/crd/$${plural}.sshgw.scclabs.dev.yaml"; \
		if [ ! -f "$$chart" ]; then \
			echo "Missing chart CRD template: $$chart" >&2; \
			exit 1; \
		fi; \
		diff -u \
			<(sed '/^---$$/d' "$$base") \
			<(sed -e '/^{{- if \.Values\.crd\.enabled }}$$/d' \
				-e '/^    {{- if \.Values\.crd\.keep }}$$/d' \
				-e '/^    "helm\.sh\/resource-policy": keep$$/d' \
				-e '/^    {{- end }}$$/d' \
				-e '/^{{- end }}$$/d' "$$chart"); \
	done

.PHONY: verify-proxy-deps
verify-proxy-deps: ## Verify cmd/sshgw-proxy has no k8s, Prometheus, gRPC, OpenTelemetry, or zap dependencies.
	@set -euo pipefail; \
	deps="$$(go list -deps ./cmd/sshgw-proxy)"; \
	if printf '%s\n' "$$deps" | grep -E '^(k8s\.io|sigs\.k8s\.io|github\.com/prometheus|google\.golang\.org|go\.opentelemetry\.io|go\.uber\.org/zap)(/|$$)'; then \
		echo "ERROR: ./cmd/sshgw-proxy contains forbidden dependencies" >&2; \
		exit 1; \
	fi

.PHONY: verify-doc-consistency
verify-doc-consistency: ## Verify docs, API GoDoc, Chart version, and Prometheus metrics are consistent.
	@set -euo pipefail; \
	stale="$$(grep -rnE --exclude=implementation-plan.md 'always ignored automatically|(自动忽略|自动豁免).*127\.0\.0\.1|127\.0\.0\.1.*(自动忽略|自动豁免)' api/ docs/ README.md | grep -Ev '不会|不自动|not automatically|NOT automatically' || true)"; \
	if [ -n "$$stale" ]; then \
		printf '%s\n' "$$stale" >&2; \
		echo "ERROR: stale loopback auto-ignore claim found" >&2; \
		exit 1; \
	fi; \
	chart_ver="$$(sed -n 's/^version:[[:space:]]*//p' $(HELM_CHART_DIR)/Chart.yaml | tr -d '\042\047 ')"; \
	app_ver="$$(sed -n 's/^appVersion:[[:space:]]*//p' $(HELM_CHART_DIR)/Chart.yaml | tr -d '\042\047 ')"; \
	if [ -z "$$chart_ver" ] || [ "$$chart_ver" != "$$app_ver" ]; then \
		echo "ERROR: Chart.yaml version ($$chart_ver) != appVersion ($$app_ver)" >&2; \
		exit 1; \
	fi; \
	for vf in pkg/sshgateway/secret.go Dockerfile .ko.yaml cmd/main_test.go docs/deployment.md docs/development.md; do \
		if ! grep -Fq "$$app_ver" "$$vf"; then \
			echo "ERROR: $$vf does not match Chart.yaml appVersion ($$app_ver)" >&2; \
			exit 1; \
		fi; \
	done; \
	for f in internal/proxy/metrics.go internal/controller/metrics.go; do \
		metrics="$$(grep -v '^[[:space:]]*//' "$$f" | grep -oE 'sshgw_[a-z0-9]+(_[a-z0-9]+)+' | sed -E 's/_(bucket|sum|count)$$//' | sort -u)"; \
		for m in $$metrics; do \
			if ! grep -qw "$$m" docs/deployment.md; then \
				echo "ERROR: metric $$m from $$f missing in docs/deployment.md" >&2; \
				exit 1; \
			fi; \
		done; \
	done

.PHONY: helm-package
helm-package: install-helm ## Package the Helm chart into dist/. CHART_VERSION sets the chart and app version.
	mkdir -p dist
	$(HELM) package $(HELM_CHART_DIR) --destination dist \
		$(if $(CHART_VERSION),--version $(CHART_VERSION) --app-version $(CHART_VERSION))

.PHONY: helm-push
helm-push: install-helm ## Push dist/sshgw-CHART_VERSION.tgz to HELM_OCI_REPO. Log in to the registry first.
	@test -n "$(CHART_VERSION)" || { echo "CHART_VERSION is required"; exit 1; }
	$(HELM) push dist/sshgw-$(CHART_VERSION).tgz $(HELM_OCI_REPO)
