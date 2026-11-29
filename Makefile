IMG ?= fail2kube:dev
KIND_CLUSTER ?= fail2kube-dev
CONTROLLER_GEN ?= $(shell command -v controller-gen 2>/dev/null || echo $(HOME)/go/bin/controller-gen)
ENVTEST ?= $(shell command -v setup-envtest 2>/dev/null || echo $(HOME)/go/bin/setup-envtest)

.PHONY: all manifests generate fmt vet test build build-cli run install uninstall docker-build kind-load deploy undeploy

all: build

manifests:
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd paths="./..." output:crd:artifacts:config=config/crd/bases

generate:
	$(CONTROLLER_GEN) object paths="./..."

fmt:
	go fmt ./...

vet:
	go vet ./...

test: manifests generate fmt vet
	KUBEBUILDER_ASSETS="$${KUBEBUILDER_ASSETS:-$$($(ENVTEST) use -p path 2>/dev/null || true)}" go test -v ./... -coverprofile cover.out

build: manifests generate fmt vet
	go build -o bin/manager ./cmd/main.go

build-cli:
	go build -o bin/kubectl-fail2kube ./cmd/kubectl-fail2kube

run: manifests generate fmt vet
	go run ./cmd/main.go

install: manifests
	kubectl apply -f config/crd/bases

uninstall:
	kubectl delete --ignore-not-found=true -f config/crd/bases

docker-build:
	docker build -t $(IMG) .

kind-load:
	kind load docker-image $(IMG) --name $(KIND_CLUSTER)

deploy: manifests
	kubectl apply -f config/crd/bases
	kubectl apply -f config/manager/manager.yaml
	kubectl apply -f config/rbac/

undeploy:
	kubectl delete --ignore-not-found=true -f config/rbac/
	kubectl delete --ignore-not-found=true -f config/manager/manager.yaml
