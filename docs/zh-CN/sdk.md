# openaic C SDK（预览）

## 形态

- 打过 AIC 补丁的 OpenSSL 3.5.10（`libcrypto`/`libssl`）是 TLS/X.509 后端。
- `libopenaic` 提供 AIC-JWT/JWK/SPIFFE/plugin 等辅助能力。
- `libopenaic-clc` 提供 CLC 核心/画像辅助能力（不依赖 OpenSSL）。
- `openaic-tool` 是命令行工具。

打过补丁的 OpenSSL 构建不能与系统 OpenSSL 在同一进程中混用。

## 构建与安装

```sh
make fetch
make build
make install-sdk DESTDIR=/tmp/openaic-sdk OPENAIC_LIBSUBDIR=lib64
```

## pkg-config

```sh
export PKG_CONFIG_PATH=/tmp/openaic-sdk$PWD/build/install/lib64/pkgconfig
pkg-config --cflags --libs openaic
```

## AIC 验证

- non-critical AIC：配置 AIC flags 后验证。
- critical AIC：在 `X509_verify_cert()` / TLS 链验证中自动验证。
- 缺少 AIC：仅在设置 `AIC_VERIFY_REQUIRE` 时失败。

AIC 相关验证错误码：
- `X509_V_ERR_AIC_MISSING`
- `X509_V_ERR_AIC_EXTENSION_INVALID`
- `X509_V_ERR_AIC_PRINCIPAL_NOT_FOUND`
- `X509_V_ERR_AIC_PRINCIPAL_MISMATCH`
- `X509_V_ERR_AIC_DELEGATION_SIGNATURE_INVALID`
- `X509_V_ERR_AIC_POLICY_INVALID`
- `X509_V_ERR_AIC_REPLAY`

示例：

```c
X509_VERIFY_PARAM_set_aic_flags(SSL_CTX_get0_param(ctx),
                                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
```

或：

```c
SSL_CTX_set_aic_verify(ctx, AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
```

如需 principal 查找，请在实际使用的 `X509_STORE` 上配置
`X509_STORE_set_aic_principal_cb()`。如需重放保护，请配置
`X509_STORE_set_aic_replay()` 和 `AIC_REPLAY_CTX`。


## 说明

- TLS 会话恢复/ticket 会复用已验证会话，不会重新执行 `X509_verify_cert()`
  或 AIC 检查；若每次连接都必须重新验证 AIC，请禁用会话恢复。
- `X509_V_FLAG_IGNORE_CRITICAL` 不能绕过 AIC 验证失败。
