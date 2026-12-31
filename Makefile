include config.mk

# ── platform helpers ─────────────────────────────────────────────────────
UNAME_S := $(shell uname -s 2>/dev/null || echo unknown)
ifeq ($(UNAME_S),Darwin)
SHA256SUM ?= shasum -a 256
NPROC := $(shell sysctl -n hw.ncpu 2>/dev/null || echo 2)
TEST_ENV = DYLD_LIBRARY_PATH=$(abspath $(PATCH_DIR))$(if $(DYLD_LIBRARY_PATH),:$(DYLD_LIBRARY_PATH))
SDK_SHLIB_EXT := 0.dylib
SDK_DEV_EXT := dylib
SDK_SHARED_FLAG := -dynamiclib
SDK_SHARED_GLOB := build/sdk/libopenaic*.dylib
OPENSSL_SHLIB_EXT := 3.dylib
SDK_SHLIB_ID = -Wl,-install_name,@rpath/$(1).$(SDK_SHLIB_EXT)
else
SHA256SUM ?= sha256sum
NPROC := $(shell nproc 2>/dev/null || echo 2)
TEST_ENV =
SDK_SHLIB_EXT := so.0
SDK_DEV_EXT := so
SDK_SHARED_FLAG := -shared
SDK_SHARED_GLOB := build/sdk/libopenaic*.so*
OPENSSL_SHLIB_EXT := so.3
SDK_SHLIB_ID = -Wl,-soname,$(1).$(SDK_SHLIB_EXT)
endif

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
	@cd $(CURDIR) && $(SHA256SUM) -c $(OPENSSL_TARBALL).sha256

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
PATCH_STAMP := $(PATCH_DIR)/.aic-built

$(PATCH_STAMP): $(OPENSSL_TARBALL) $(PATCH_FILE) config.mk
	@rm -rf $(PATCH_DIR)
	@mkdir -p $(PATCH_DIR)
	@tar -xzf $(OPENSSL_TARBALL) -C $(PATCH_DIR) --strip-components=1
	@cd $(PATCH_DIR) && patch -p1 < $(CURDIR)/$(PATCH_FILE) >/dev/null
	@cd $(PATCH_DIR) && ./Configure $(OPENSSL_CONFIGURE_ARGS) >/dev/null
	@$(MAKE) -C $(PATCH_DIR) -j1 build_libs build_apps
	@touch $@
	@echo ">> OpenSSL $(OPENSSL_VERSION)+AIC built at $(PATCH_DIR)"

.PHONY: build
build: $(PATCH_STAMP)
	@echo ">> OpenSSL $(OPENSSL_VERSION)+AIC ready at $(PATCH_DIR)"

# ── tests ─────────────────────────────────────────────────────────────────
.PHONY: test
test: build
	@$(MAKE) -C $(PATCH_DIR) -j"$(NPROC)" test >/tmp/openaic-ossl-test.log 2>&1 || { \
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
openaic-tool: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build
	@$(CC) -o build/openaic-tool cmd/openaic-tool/main.c lib/openaic.c \
		lib/cjson/cJSON.c src/aick_jwt.c src/aick_jwk.c src/aick_spiffe.c \
		src/aick_plugin.c src/aick_jwt_bridge.c src/aick_nonce_file.c src/aick_digest.c \
		-Ilib -Ilib/cjson -Isrc -Iclc -DAICK_HAVE_OPENSSL \
		-I$(PATCH_DIR)/include $(OPENAIC_TOOL_LDFLAGS) \
		-lcrypto-aic -lssl-aic -lm -Wall -Wextra -O2
	@echo ">> openaic-tool built at build/openaic-tool"

$(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a: $(OPENSSL_TARBALL) $(PATCH_FILE)
	@rm -rf $(PATCH_DIR)
	@mkdir -p $(PATCH_DIR)
	@tar -xzf $(OPENSSL_TARBALL) -C $(PATCH_DIR) --strip-components=1
	@cd $(PATCH_DIR) && patch -p1 < $(CURDIR)/$(PATCH_FILE) >/dev/null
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
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_ext_test test/vectors/out
	@$(CC) -o build/aic_chain_test test/aic_chain_test.c lib/openaic.c lib/cjson/cJSON.c \
		-Ilib -Ilib/cjson -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_chain_test test/vectors/out
	@$(CC) -o build/pkcs7_ts_mldsa_test test/pkcs7_ts_mldsa_test.c \
		-I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/pkcs7_ts_mldsa_test test/vectors/out
	@$(CC) -o build/replay_store_test test/replay_store_test.c src/aick_replay_file.c \
		-Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/replay_store_test
	@$(CC) -o build/replay_cache_test test/replay_cache_test.c \
		-Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2 -pthread
	@$(TEST_ENV) ./build/replay_cache_test
	@$(CC) -o build/nonce_file_test test/nonce_file_test.c src/aick_nonce_file.c \
		-Isrc -Wall -Wextra -O2
	@./build/nonce_file_test
	@$(CC) -o build/aic_lifecycle_test test/aic_lifecycle_test.c \
		-Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_lifecycle_test test/vectors/out
	@$(CC) -o build/principal_store_test test/principal_store_test.c src/aick_principal.c \
		-Ilib -Ilib/cjson -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/principal_store_test test/vectors/out
	@echo ">> AIC extension tests OK"

# ── patch regeneration ────────────────────────────────────────────────────
.PHONY: gen-patch
gen-patch:
	@cd $(OPENSSL_SRC) && test -d .git || { echo ">> no surgery tree; run: extract+init"; exit 1; }
	@cd $(OPENSSL_SRC) && test -z "$$(git status --porcelain)" || { echo ">> surgery tree has uncommitted changes; commit them first"; exit 1; }
	@cd $(OPENSSL_SRC) && base=$$(git rev-parse --verify openssl-3.5.10-base 2>/dev/null || git rev-list --max-parents=0 HEAD | tail -n 1) && git diff --binary $$base..HEAD > $(CURDIR)/$(PATCH_FILE)
	@echo ">> wrote $(PATCH_FILE)"
	@echo "   verify: git apply --check $(CURDIR)/$(PATCH_FILE)  # against pristine v3.5.10"

.PHONY: test-tls
test-tls: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build
	@$(CC) -o build/aic_tls_test test/aic_tls_test.c 		-Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lssl-aic -lcrypto-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_tls_test test/vectors/out
	@$(CC) -o build/aic_pqc_tls_test test/aic_pqc_tls_test.c -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lssl-aic -lcrypto-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_pqc_tls_test test/vectors/out
	@echo ">> AIC TLS tests OK"

.PHONY: test-tls-interop
test-tls-interop: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@sh ci/tls-interop-smoke.sh

.PHONY: test-cross
test-cross: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build
	@$(CC) -o build/aic_cross_language_test test/aic_cross_language_test.c \
		lib/cjson/cJSON.c -Ilib/cjson -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_cross_language_test test/cross_language
	@$(CC) -o build/clc_cross_language test/clc_cross_language.c \
		clc/clc.c clc/jcs.c lib/cjson/cJSON.c -Iclc -Ilib/cjson \
		-Wall -Wextra -O2 -lm
	@./build/clc_cross_language test/cross_language/clc-differential-fuzz.json
	@echo ">> cross-language interop tests OK"

.PHONY: test-all
test-all: test-clc test-aic test-tls test-tls-interop test-verify-jwt test-cross
	@echo ">> all public openaic tests OK"

.PHONY: test-openssl
test-openssl: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@$(MAKE) -C $(PATCH_DIR) -j"$(NPROC)" test \
		TESTS="test_x509 test_internal_x509 test_verify test_ssl test_sslapi test_ordinals" >/tmp/openaic-ossl-targeted.log 2>&1 || { \
		echo ">> OpenSSL targeted test failure, tail:"; tail -40 /tmp/openaic-ossl-targeted.log; exit 1; }
	@echo ">> OpenSSL targeted tests OK"

.PHONY: test-asan
test-asan:
	@sh ci/asan.sh

.PHONY: check-patch
check-patch:
	@sh ci/check-patch.sh

.PHONY: win-cross
win-cross:
	@sh ci/win-cross-build.sh

.PHONY: check-abi
check-abi: sdk-libs
	@sh ci/check-abi.sh

.PHONY: test-fuzz
test-fuzz:
	@sh ci/fuzz-smoke.sh

.PHONY: test-redis
test-redis:
	@sh ci/redis-replay-smoke.sh

.PHONY: test-sql
test-sql:
	@sh ci/sqlite-replay-smoke.sh

.PHONY: test-sql-asan
test-sql-asan:
	@sh ci/sqlite-replay-asan.sh

.PHONY: coverage-smoke
coverage-smoke:
	@sh ci/coverage-smoke.sh

.PHONY: cppcheck-smoke
cppcheck-smoke:
	@sh ci/cppcheck-smoke.sh

.PHONY: tsan-replay-smoke
tsan-replay-smoke:
	@sh ci/tsan-replay-smoke.sh

.PHONY: valgrind-smoke
valgrind-smoke:
	@sh ci/valgrind-smoke.sh

.PHONY: test-postgres
test-postgres:
	@sh ci/postgres-replay-smoke.sh

.PHONY: test-mysql
test-mysql:
	@sh ci/mysql-replay-smoke.sh

.PHONY: test-sdk-interop
test-sdk-interop:
	@sh ci/real-sdk-interop.sh

.PHONY: test-full
test-full: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@$(MAKE) -C $(PATCH_DIR) -j"$(NPROC)" test \
		>/tmp/openaic-ossl-test.log 2>&1 || { \
		echo ">> OpenSSL full test failure, tail:"; tail -40 /tmp/openaic-ossl-test.log; exit 1; }
	@echo ">> OpenSSL full test suite OK"

.PHONY: clean
clean:
	@rm -rf $(PATCH_DIR) build
	@echo ">> cleaned build dirs (kept $(OPENSSL_TARBALL) and $(OPENSSL_SRC))"

.PHONY: distclean
distclean: clean
	@rm -rf $(OPENSSL_SRC) $(OPENSSL_TARBALL) $(OPENSSL_TARBALL).sha256

OPENAIC_LIBSUBDIR ?= lib64
OPENAIC_SDK_PREFIX ?= $(INSTALL_PREFIX)
OPENAIC_SDK_LIBDIR := $(DESTDIR)$(OPENAIC_SDK_PREFIX)/$(OPENAIC_LIBSUBDIR)
OPENAIC_SDK_INCDIR := $(DESTDIR)$(OPENAIC_SDK_PREFIX)/include
OPENAIC_SDK_BINDIR := $(DESTDIR)$(OPENAIC_SDK_PREFIX)/bin
OPENAIC_SDK_PCDIR  := $(OPENAIC_SDK_LIBDIR)/pkgconfig
OPENAIC_CFLAGS := -fPIC -Wall -Wextra -O2 -Ilib -Ilib/cjson -Isrc -Iclc -I$(PATCH_DIR)/include -DAICK_HAVE_OPENSSL
ifeq ($(UNAME_S),Darwin)
OPENAIC_LDFLAGS := -L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) -Wl,-rpath,@loader_path -pthread
OPENAIC_TOOL_LDFLAGS := $(OPENAIC_LDFLAGS) -Wl,-rpath,@executable_path/../$(OPENAIC_LIBSUBDIR)
OPENAIC_PC_RPATH = -Wl,-rpath,$(OPENAIC_SDK_PREFIX)/$(OPENAIC_LIBSUBDIR)
else
OPENAIC_LDFLAGS := -L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) -pthread
OPENAIC_TOOL_LDFLAGS := $(OPENAIC_LDFLAGS)
OPENAIC_PC_RPATH =
endif

.PHONY: sdk-libs
sdk-libs: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build/sdk
	@$(CC) $(OPENAIC_CFLAGS) -c lib/cjson/cJSON.c -o build/sdk/cJSON.o
	@$(AR) rcs build/sdk/libopenaic-cjson.a build/sdk/cJSON.o
	@$(CC) $(SDK_SHARED_FLAG) -fPIC -o build/sdk/libopenaic-cjson.$(SDK_SHLIB_EXT) $(OPENAIC_CFLAGS) lib/cjson/cJSON.c $(call SDK_SHLIB_ID,libopenaic-cjson)
	@ln -sf libopenaic-cjson.$(SDK_SHLIB_EXT) build/sdk/libopenaic-cjson.$(SDK_DEV_EXT)
	@$(CC) $(OPENAIC_CFLAGS) -c lib/openaic.c -o build/sdk/openaic.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_jwt.c -o build/sdk/aick_jwt.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_jwk.c -o build/sdk/aick_jwk.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_spiffe.c -o build/sdk/aick_spiffe.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_plugin.c -o build/sdk/aick_plugin.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_jwt_bridge.c -o build/sdk/aick_jwt_bridge.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_nonce_file.c -o build/sdk/aick_nonce_file.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_digest.c -o build/sdk/aick_digest.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_replay_file.c -o build/sdk/aick_replay_file.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_replay_redis.c -o build/sdk/aick_replay_redis.o
	@$(CC) $(OPENAIC_CFLAGS) -c src/aick_principal.c -o build/sdk/aick_principal.o
	@$(AR) rcs build/sdk/libopenaic.a build/sdk/openaic.o build/sdk/aick_jwt.o build/sdk/aick_jwk.o build/sdk/aick_spiffe.o build/sdk/aick_plugin.o build/sdk/aick_jwt_bridge.o build/sdk/aick_nonce_file.o build/sdk/aick_digest.o build/sdk/aick_replay_file.o build/sdk/aick_principal.o build/sdk/aick_replay_redis.o
	@$(CC) $(SDK_SHARED_FLAG) -fPIC -o build/sdk/libopenaic.$(SDK_SHLIB_EXT) build/sdk/openaic.o build/sdk/aick_jwt.o build/sdk/aick_jwk.o build/sdk/aick_spiffe.o build/sdk/aick_plugin.o build/sdk/aick_jwt_bridge.o build/sdk/aick_nonce_file.o build/sdk/aick_digest.o build/sdk/aick_replay_file.o build/sdk/aick_principal.o build/sdk/aick_replay_redis.o -Lbuild/sdk -lopenaic-cjson $(OPENAIC_LDFLAGS) -lcrypto-aic -lssl-aic -lm $(call SDK_SHLIB_ID,libopenaic)
	@ln -sf libopenaic.$(SDK_SHLIB_EXT) build/sdk/libopenaic.$(SDK_DEV_EXT)
	@$(CC) $(OPENAIC_CFLAGS) -c clc/clc.c -o build/sdk/clc.o
	@$(CC) $(OPENAIC_CFLAGS) -c clc/jcs.c -o build/sdk/jcs.o
	@$(CC) $(OPENAIC_CFLAGS) -c clc/clc_profile_util.c -o build/sdk/clc_profile_util.o
	@$(CC) $(OPENAIC_CFLAGS) -c clc/clc_digest.c -o build/sdk/clc_digest.o
	@$(CC) $(OPENAIC_CFLAGS) -c clc/clc_time.c -o build/sdk/clc_time.o
	@$(CC) $(OPENAIC_CFLAGS) -c clc/clc_action.c -o build/sdk/clc_action.o
	@$(AR) rcs build/sdk/libopenaic-clc.a build/sdk/clc.o build/sdk/jcs.o build/sdk/clc_profile_util.o build/sdk/clc_digest.o build/sdk/clc_time.o build/sdk/clc_action.o build/sdk/aick_digest.o
	@$(CC) $(SDK_SHARED_FLAG) -fPIC -o build/sdk/libopenaic-clc.$(SDK_SHLIB_EXT) build/sdk/clc.o build/sdk/jcs.o build/sdk/clc_profile_util.o build/sdk/clc_digest.o build/sdk/clc_time.o build/sdk/clc_action.o build/sdk/aick_digest.o -Lbuild/sdk -lopenaic-cjson -lm $(call SDK_SHLIB_ID,libopenaic-clc)
	@ln -sf libopenaic-clc.$(SDK_SHLIB_EXT) build/sdk/libopenaic-clc.$(SDK_DEV_EXT)
	@$(CC) -o build/openaic-tool cmd/openaic-tool/main.c build/sdk/libopenaic.a build/sdk/libopenaic-clc.a build/sdk/libopenaic-cjson.a \
		$(OPENAIC_CFLAGS) $(OPENAIC_TOOL_LDFLAGS) -lcrypto-aic -lssl-aic -lm -Wall -Wextra -O2
	@echo ">> SDK libraries built in build/sdk"

.PHONY: install-sdk
install-sdk: sdk-libs
	@mkdir -p $(OPENAIC_SDK_LIBDIR) $(OPENAIC_SDK_INCDIR)/openaic $(OPENAIC_SDK_BINDIR) $(OPENAIC_SDK_PCDIR)
	@$(MAKE) -C $(PATCH_DIR) install_sw DESTDIR=$(DESTDIR) INSTALLTOP=$(OPENAIC_SDK_PREFIX) LIBDIR=$(OPENAIC_LIBSUBDIR) >/tmp/openaic-install-sw.log 2>&1 || (tail -40 /tmp/openaic-install-sw.log; exit 1)
	@cp -f lib/openaic.h lib/cjson/cJSON.h $(OPENAIC_SDK_INCDIR)/openaic/
	@cp -f src/aick.h src/aick_jwk.h src/aick_spiffe.h src/aick_plugin.h src/aick_jwt_bridge.h src/aick_nonce_file.h src/aick_digest.h src/aick_replay_file.h src/aick_replay_redis.h src/aick_principal.h $(OPENAIC_SDK_INCDIR)/openaic/
	@cp -f clc/clc.h clc/clc_profile.h $(OPENAIC_SDK_INCDIR)/openaic/
	@cp -f build/sdk/libopenaic*.a $(SDK_SHARED_GLOB) $(OPENAIC_SDK_LIBDIR)/
	@cp -f build/openaic-tool $(OPENAIC_SDK_BINDIR)/
	@sed -e 's|@PREFIX@|$(OPENAIC_SDK_PREFIX)|g' -e 's|@VERSION@|$(OPENAIC_VERSION)|g' -e 's|@LIBSUBDIR@|$(OPENAIC_LIBSUBDIR)|g' -e 's|@RPATH_LIBS@|$(OPENAIC_PC_RPATH)|g' packaging/openaic.pc.in > $(OPENAIC_SDK_PCDIR)/openaic.pc
	@mkdir -p $(OPENAIC_SDK_LIBDIR)/cmake/openaic
	@sed -e 's|@VERSION@|$(OPENAIC_VERSION)|g' -e 's|@LIBSUBDIR@|$(OPENAIC_LIBSUBDIR)|g' -e 's|@SDK_LIB_SUFFIX@|$(SDK_SHLIB_EXT)|g' -e 's|@OPENSSL_LIB_SUFFIX@|$(OPENSSL_SHLIB_EXT)|g' packaging/openaicConfig.cmake.in > $(OPENAIC_SDK_LIBDIR)/cmake/openaic/openaicConfig.cmake
	@printf 'set(PACKAGE_VERSION "%s")\nset(PACKAGE_VERSION_COMPATIBLE TRUE)\n' "$(OPENAIC_VERSION)" > $(OPENAIC_SDK_LIBDIR)/cmake/openaic/openaicConfigVersion.cmake
	@echo ">> SDK installed to $(DESTDIR)$(OPENAIC_SDK_PREFIX)"

.PHONY: examples
examples: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build
	@$(CC) -o build/example-verify-cert examples/verify_cert.c -Isrc -I$(PATCH_DIR)/include -L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) -lcrypto-aic -lssl-aic -Wall -Wextra -O2
	@$(CC) -o build/example-tls-aic examples/tls_aic.c -Isrc -I$(PATCH_DIR)/include -L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) -lssl-aic -lcrypto-aic -Wall -Wextra -O2
	@echo ">> examples built in build/"

DIST_DIR := build/dist
DIST_TAG ?=
DIST_NAME := openaic-$(OPENAIC_VERSION)$(DIST_TAG)

.PHONY: dist-sdk
dist-sdk: sdk-libs
	@rm -rf $(DIST_DIR)/root $(DIST_DIR)/$(DIST_NAME).tar.gz
	@mkdir -p $(DIST_DIR)
	@$(MAKE) install-sdk DESTDIR=$(CURDIR)/$(DIST_DIR)/root OPENAIC_SDK_PREFIX=/usr/local/openaic OPENAIC_LIBSUBDIR=$(OPENAIC_LIBSUBDIR) >/tmp/openaic-dist-install.log 2>&1 || (tail -40 /tmp/openaic-dist-install.log; exit 1)
	@mkdir -p $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/docs/zh-CN
	@cp -f README.md README.zh-CN.md LICENSE $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/
	@cp -f docs/*.md $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/docs/
	@cp -f docs/zh-CN/*.md $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/docs/zh-CN/
	@printf '%s\n' \
		'openaic SDK $(OPENAIC_VERSION) (preview)' \
		'Extract into /usr/local/openaic (pkg-config prefix is /usr/local/openaic) or adjust paths.' \
		'Headers live under the isolated prefix (/usr/local/openaic/include/openssl) to avoid system OpenSSL header collisions.' \
		'Patched OpenSSL $(OPENSSL_VERSION) libraries are libcrypto-aic/libssl-aic; do not mix with system OpenSSL in one process.' \
		> $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/INSTALL.txt
	@sh ci/make-sbom.sh $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/SBOM.json \
		$(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/BUILD-INFO.txt
	@cp -f $(DIST_DIR)/root/usr/local/openaic/share/doc/openaic/SBOM.json $(DIST_DIR)/$(DIST_NAME).cdx.json
	@python3 ci/make-tar.py $(DIST_DIR)/root/usr/local/openaic $(DIST_DIR)/$(DIST_NAME).tar.gz
	@(cd $(DIST_DIR) && $(SHA256SUM) $(DIST_NAME).tar.gz > $(DIST_NAME).tar.gz.sha256)
	@echo ">> wrote $(DIST_DIR)/$(DIST_NAME).tar.gz (+ .sha256 + .cdx.json)"

.PHONY: sign-dist
sign-dist:
	@test -n "$(SIGNING_KEY)" || { echo "ERROR: set SIGNING_KEY=<gpg key id or fingerprint>"; exit 1; }
	@test -f $(DIST_DIR)/$(DIST_NAME).tar.gz || { echo "ERROR: $(DIST_DIR)/$(DIST_NAME).tar.gz missing; run make dist-sdk first"; exit 1; }
	@command -v gpg >/dev/null 2>&1 || { echo "ERROR: gpg not found"; exit 1; }
	@if [ -n "$$GPG_PASSPHRASE" ]; then \
		gpg --batch --yes --pinentry-mode loopback --passphrase "$$GPG_PASSPHRASE" --local-user "$(SIGNING_KEY)" --armor --detach-sign --output $(DIST_DIR)/$(DIST_NAME).tar.gz.asc $(DIST_DIR)/$(DIST_NAME).tar.gz; \
	else \
		gpg --batch --yes --local-user "$(SIGNING_KEY)" --armor --detach-sign --output $(DIST_DIR)/$(DIST_NAME).tar.gz.asc $(DIST_DIR)/$(DIST_NAME).tar.gz; \
	fi
	@echo ">> wrote $(DIST_DIR)/$(DIST_NAME).tar.gz.asc"

.PHONY: bench
bench: $(PATCH_DIR)/libcrypto-aic.a $(PATCH_DIR)/libssl-aic.a
	@mkdir -p build
	@$(CC) -o build/aic_bench test/aic_bench.c -Isrc -I$(PATCH_DIR)/include \
		-L$(PATCH_DIR) -Wl,-rpath,$(abspath $(PATCH_DIR)) \
		-lssl-aic -lcrypto-aic -Wall -Wextra -O2
	@$(TEST_ENV) ./build/aic_bench test/vectors/out $(ITERS)

.PHONY: check-dist
check-dist: dist-sdk
	@sh ci/check-dist.sh

.PHONY: check-repro-dist
check-repro-dist: dist-sdk
	@sh ci/check-repro-dist.sh

.PHONY: test-sdk
test-sdk:
	@rm -rf /tmp/openaic-sdk-stage
	@$(MAKE) install-sdk DESTDIR=/tmp/openaic-sdk-stage OPENAIC_LIBSUBDIR=$(OPENAIC_LIBSUBDIR) >/tmp/openaic-sdk-install.log 2>&1 || (tail -40 /tmp/openaic-sdk-install.log; exit 1)
	@STAGE=/tmp/openaic-sdk-stage$(INSTALL_PREFIX); \
	printf '%s\n' '#include <stdio.h>' '#include <openssl/aic.h>' '#include <openaic/openaic.h>' '#include <openaic/clc.h>' 'int main(void){printf("%s\n", X509_verify_cert_error_string(X509_V_ERR_AIC_MISSING)); printf("%s\n", CLC_REVISION_STRING); return 0;}' > /tmp/openaic-sdk-consumer.c; \
	$(CC) -o /tmp/openaic-sdk-consumer /tmp/openaic-sdk-consumer.c -I"$$STAGE/include" -I"$$STAGE/include/openaic" -DAICK_HAVE_OPENSSL -L"$$STAGE/$(OPENAIC_LIBSUBDIR)" -lopenaic -lopenaic-clc -lopenaic-cjson -lssl-aic -lcrypto-aic -lm -Wl,-rpath,"$$STAGE/$(OPENAIC_LIBSUBDIR)"; \
	/tmp/openaic-sdk-consumer >/tmp/openaic-sdk-consumer.out; \
	grep -q "AIC extension required but missing" /tmp/openaic-sdk-consumer.out; \
	grep -q "CLC-1.20" /tmp/openaic-sdk-consumer.out
	@if command -v cmake >/dev/null 2>&1; then sh ci/sdk-cmake-smoke.sh "/tmp/openaic-sdk-stage$(INSTALL_PREFIX)"; fi
	@echo ">> SDK consumer smoke OK"

.PHONY: check-json
check-json:
\t@echo "cJSON vendored: $$(wc -l < lib/cjson/cJSON.c) lines, $$(wc -l < lib/cjson/cJSON.h) header lines"
