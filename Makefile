#!make
.DEFAULT_GOAL := help

DOCKER ?= sh scripts/docker/run-docker.sh
include scripts/docker/java-builder.mk
BUILD_DIR := build
VERSION  := $(shell grep '^version = ' java-plugin/build.gradle.kts | sed 's/version = "\(.*\)"/\1/')
JAR_NAME := command-plugin-adrecon-$(VERSION).jar
PLUGIN_DIR ?= /srv/tuoni/plugins/server
TUONI ?= tuoni

.PHONY: help build build-dotnet build-linux build-windows-native install clean

help:
	@printf '%s\n' 'make build  Build selected execunits and the plugin JAR with Docker' 'make build-dotnet  Export selected .NET formats' 'make build-linux  Export the Linux native library' 'make build-windows-native  Export Windows native DLLs' 'make install  Build, copy the plugin JAR to Tuoni and restart' 'make clean  Remove extracted build artifacts'

build: check-java-builder
	@$(MAKE) clean
	@mkdir -p -- "$(BUILD_DIR)"
	DOCKER_BUILDKIT=1 $(DOCKER) build $(DOCKER_BUILD_FLAGS) \
		-f scripts/docker/Dockerfile \
		--target artifacts \
		--build-arg VERSION=$(VERSION) \
		--output "type=local,dest=$(BUILD_DIR)/" \
		.
	@printf '%s\n' "Built $(BUILD_DIR)/$(JAR_NAME)" "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_exe" "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_dll" "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_dll_method"

build-dotnet:
	@mkdir -p -- "$(BUILD_DIR)"
	DOCKER_BUILDKIT=1 $(DOCKER) build $(DOCKER_BUILD_FLAGS) \
		-f scripts/docker/Dockerfile \
		--target dotnet-artifacts \
		--output "type=local,dest=$(BUILD_DIR)/" \
		.
	@printf '%s\n' "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_exe" "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_dll" "Built $(BUILD_DIR)/command-adrecon-execunit.dotnet_dll_method"

build-linux:
	@printf '%s\n' 'No build-linux artifacts are selected.' >&2; exit 2

build-windows-native:
	@printf '%s\n' 'No build-windows-native artifacts are selected.' >&2; exit 2

install: build
	sh scripts/install/install-plugin.sh "$(BUILD_DIR)/$(JAR_NAME)" "$(PLUGIN_DIR)" "$(TUONI)"

clean:
	@set -eu; \
	project_dir=$$(pwd -P); \
	for candidate in "$(BUILD_DIR)" exec-code/linux/build exec-code/win-native/build; do \
		if [ ! -d "$$candidate" ]; then continue; fi; \
		artifact_dir=$$(CDPATH= cd -- "$$candidate" && pwd -P); \
		if [ "$$artifact_dir" != "$$project_dir/$$candidate" ]; then printf "%s\n" "Refusing to clean redirected build directory: $$candidate" >&2; exit 1; fi; \
		rm -rf -- "$$artifact_dir"; \
	done
