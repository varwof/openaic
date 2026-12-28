include config.mk

# ── downloads ─────────────────────────────────────────────────────────────
.PHONY: fetch
fetch:
	@test -f $(OPENSSL_TARBALL) || { \
		echo ">> downloading $(OPENSSL_TARBALL)"; \
		if [ -n "$(CONNECTION_PROXY)" ]; then \
			curl -fL --socks5-hostname $(CONNECTION_PROXY) -o $(OPENSSL_TARBALL) \
				$(OPENSSL_URL_BASE)/$(OPENSSL_TARBALL); \
		else \
			curl -fL -o $(OPENSSL_TARBALL) $(OPENSSL_URL_BASE)/$(OPENSSL_TARBALL); \
		fi; \
		curl -fL -o $(OPENSSL_TARBALL).sha256 $(OPENSSL_URL_BASE)/$(OPENSSL_TARBALL).sha256; \
	}
	@echo ">> verifying sha256"
	@cd $(CURDIR) && sha256sum -c $(OPENSSL_TARBALL).sha256

.PHONY: extract
extract: fetch
	@if [ ! -d $(OPENSSL_SRC) ]; then \
		tar -xzf $(OPENSSL_TARBALL) && mv openssl-$(OPENSSL_VERSION) $(OPENSSL_SRC); \
	fi
	@echo ">> sources ready at $(OPENSSL_SRC)"

# ── patch application ─────────────────────────────────────────────────────
# Builds from the pristine OpenSSL release tarball + the distributable patch
# $(PATCH_FILE). This keeps `make build` / `make test-aic` aligned with the
# patch artifact even when the optional surgery tree $(OPENSSL_SRC) is not
# present or not synced. The surgery tree is only used by `make gen-patch`.
.PHONY: apply-patch
apply-patch: fetch
	@rm -rf $(PATCH_DIR)
	@mkdir -p $(PATCH_DIR)
	@tar -xzf $(OPENSSL_TARBALL) -C $(PATCH_DIR) --strip-components=1
	@cd $(PATCH_DIR) && patch -p1 --dry-run < $(CURDIR)/$(PATCH_FILE) >/dev/null && patch -p1 < $(CURDIR)/$(PATCH_FILE)
	@echo ">> patch applied in $(PATCH_DIR) (pristine $(OPENSSL_TARBALL) + $(PATCH_FILE))"

# ── build ────────────────────────────────────────────────────────────────
# OpenSSL 3.5's -MMD deps race under parallel make: the same .c is compiled
# for both libcrypto-lib-* and libcrypto-shlib-* (same .d.tmp), so parallel
# make often fails; build serial to stay deterministic.
.PHONY: build
build: apply-patch
	@cd $(PATCH_DIR) && ./Configure $(OPENSSL_CONFIGURE_ARGS) >/dev/null
	@$(MAKE) -C $(PATCH_DIR) -j1 build_libs build_apps
	@echo ">> OpenSSL $(OPENSSL_VERSION)+AIC built at $(PATCH_DIR)"

# ── tests ─────────────────────────────────────────────────────────────────
.PHONY: test
test: build
	@$(MAKE) -C $(PATCH_DIR) -j"$(shell nproc 2>/dev/null || echo 2)" test >/tmp/openaic-ossl-test.log 2>&1 || { \
		echo ">> OpenSSL test failure, tail:"; tail -40 /tmp/openaic-ossl-test.log; exit 1; }
	@echo ">> OpenSSL test suite OK"
	$(MAKE) test-helper

.PHONY: test-helper
test-helper: build
	@mkdir -p build
	@$(CC) -o build/openaic_json_test test/openaic_json_test.c lib/openaic.c lib/cjson/cJSON.c \
		-Ilib -Ilib/cjson -Wall -Wextra -O2
	@./build/openaic_json_test
	@echo ">> openaic helper tests OK"

# ── CLC-v1 C core conformance (OpenSSL-free) ─────────────────────────────
# Public CLC core plus the CLC-D action identity units. The evidence /
# requirement / context / source-chain / obligation-discharge profiles live
# in openaic-enterprise.
.PHONY: test-clc
test-clc:
	@mkdir -p build
	@$(CC) -o build/clc_vectors test/clc_vectors.c clc/clc.c clc/jcs.c \
		lib/cjson/cJSON.c -Iclc -Ilib/cjson -Wall -Wextra -O2 -lm
	@./build/clc_vectors
	@echo ">> clc vector conformance OK"
	@$(CC) -o build/clc_d_vectors test/clc_d_vectors.c clc/clc.c clc/jcs.c \
		lib/cjson/cJSON.c -Iclc -Ilib/cjson -Wall -Wextra -O2 -lm
	@./build/clc_d_vectors
	@echo ">> clc-d containment/authorize-chain conformance OK"
	@$(CC) -o build/clc_property_vectors test/clc_property_vectors.c clc/clc.c clc/jcs.c \
		lib/cjson/cJSON.c -Iclc -Ilib/cjson -Wall -Wextra -O2 -lm
	@./build/clc_property_vectors
	@echo ">> clc property corpora OK"
	@$(CC) -o build/clc_test test/clc_test.c clc/clc.c clc/jcs.c \
		lib/cjson/cJSON.c -Iclc -Ilib/cjson -Wall -Wextra -O2 -lm
	@./build/clc_test
	@echo ">> clc unit tests OK"
	@$(CC) -c clc/clc_profile_util.c -Iclc -Ilib/cjson -o build/clc_profile_util.o
	@$(CC) -c clc/clc_digest.c -Iclc -Ilib/cjson -Isrc -o build/clc_digest.o
	@$(CC) -c clc/clc_time.c -Iclc -Ilib/cjson -o build/clc_time.o
	@$(CC) -c clc/clc_action.c -Iclc -Ilib/cjson -Isrc -o build/clc_action.o
	@echo ">> clc public profile/action units compile OK"

# ── openaic-tool (public AIC + AIC-JWT CLI) ───────────────────────────────
.PHONY: openaic-tool
openaic-tool: $(PATCH_DIR)/libcrypto.a $(PATCH_DIR)/libssl.a
	@mkdir -p build
	@$(CC) -o build/openaic-tool cmd/openaic-tool/main.c lib/openaic.c \
		lib/cjson/cJSON.c src/aick_jwt.c src/aick_jwk.c src/aick_spiffe.c \
		src/aick_plugin.c src/aick_jwt_bridge.c src/aick_nonce_file.c src/aick_digest.c \
		-Ilib -Ilib/cjson -Isrc -Iclc -DAICK_HAVE_OPENSSL \
		-I$(PATCH_DIR)/include -L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto -lssl -lm -Wall -Wextra -O2
	@echo ">> openaic-tool built at build/openaic-tool"

$(PATCH_DIR)/libcrypto.a $(PATCH_DIR)/libssl.a: $(OPENSSL_SRC)/.git/HEAD
	@rm -rf $(PATCH_DIR)
	@cp -r $(OPENSSL_SRC) $(PATCH_DIR)
	@cd $(PATCH_DIR) && ./Configure $(OPENSSL_CONFIGURE_ARGS) >/dev/null
	@$(MAKE) -C $(PATCH_DIR) -j1 build_libs
	@echo ">> OpenSSL libs ready at $(PATCH_DIR)"

# ── verify-jwt interop (Go supply ↔ C verify) ────────────────────────────
.PHONY: test-verify-jwt
test-verify-jwt: openaic-tool
	@mkdir -p test/verify_jwt/out
	@cd test/verify_jwt/gen && go run . -out ../out
	@bash test/verify_jwt/run.sh
	@echo ">> verify-jwt interop OK"

# ── cross consistency (Go vectors ↔ C parse) ─────────────────────────────
.PHONY: cross
cross: build test-helper
	@mkdir -p test/vectors/out
	@cd test/vectors && go mod tidy && go run . -out out/
	@echo ">> Go vectors emitted in test/vectors/out"
	@echo "(C-side round-trip asserted by test/aic_ext_test.c during test)"

# ── AIC extension tests against the patched build ─────────────────────────
.PHONY: test-aic
test-aic: build test-helper
	@mkdir -p test/vectors/out
	@cd test/vectors && go mod tidy && go run . -out out/
	@echo ">> Go vectors emitted in test/vectors/out"
	@mkdir -p build
	@$(CC) -o build/aic_ext_test test/aic_ext_test.c lib/openaic.c lib/cjson/cJSON.c \
		-Ilib -Ilib/cjson -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto -lssl -Wall -Wextra -O2
	@./build/aic_ext_test test/vectors/out
	@$(CC) -o build/aic_chain_test test/aic_chain_test.c lib/openaic.c lib/cjson/cJSON.c \
		-Ilib -Ilib/cjson -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto -lssl -Wall -Wextra -O2
	@./build/aic_chain_test test/vectors/out
	@echo ">> AIC extension tests OK"

# ── patch regeneration ────────────────────────────────────────────────────
.PHONY: gen-patch
gen-patch:
	@cd $(OPENSSL_SRC) && test -d .git || { echo ">> no surgery tree; run: extract+init"; exit 1; }
	@cd $(OPENSSL_SRC) && test -z "$$(git status --porcelain)" || { echo ">> surgery tree has uncommitted changes; commit them first"; exit 1; }
	@cd $(OPENSSL_SRC) && base=$$(git rev-list --max-parents=0 HEAD | tail -n 1) && git diff --binary $$base..HEAD > $(CURDIR)/$(PATCH_FILE)
	@echo ">> wrote $(PATCH_FILE)"
	@echo "   verify: git apply --check $(CURDIR)/$(PATCH_FILE)  # against pristine v3.5.10"

.PHONY: test-tls
test-tls: $(PATCH_DIR)/libcrypto.a $(PATCH_DIR)/libssl.a
	@mkdir -p build
	@$(CC) -o build/aic_tls_test test/aic_tls_test.c 		-Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lssl -lcrypto -Wall -Wextra -O2
	@./build/aic_tls_test
	@echo ">> AIC TLS tests OK"

.PHONY: test-all
test-all: test-clc test-aic test-tls test-verify-jwt
	@echo ">> all public openaic tests OK"

.PHONY: clean
clean:
	@rm -rf $(PATCH_DIR) build
	@echo ">> cleaned build dirs (kept $(OPENSSL_TARBALL) and $(OPENSSL_SRC))"

.PHONY: distclean
distclean: clean
	@rm -rf $(OPENSSL_SRC) $(OPENSSL_TARBALL) $(OPENSSL_TARBALL).sha256

.PHONY: check-json
check-json:
	@echo "cJSON vendored: $$(wc -l < lib/cjson/cJSON.c) lines, $$(wc -l < lib/cjson/cJSON.h) header lines"
