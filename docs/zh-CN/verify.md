# AIC 验证语义（验证钩子层）


**EN:** AIC verification semantics — layered design, `AIC_verify_cert` flow,
signature-algorithm dispatch (ECDSA/RSA-PSS/Ed25519/ML-DSA/Composite ML-DSA), anti-replay, and
security boundaries (off by default; stock OpenSSL verification unchanged).

## 分层原则

openaic 刻意把"扩展表示"与"JSON 语义"分开，使 libcrypto 补丁尽可能小且
不引入运行时外部依赖：

| 层 | 位置 | 职责 | 依赖 |
|----|------|------|------|
| 扩展方法 | libcrypto 补丁（`src/v3_aic.c`） | ASN.1 模板、d2i/i2d、打印、config v2i/i2v；parameters 不透明字节 | 无 |
| 验证钩子 | libcrypto 补丁（`src/aic_verify.c`） | DA 验签、SPKI keyHash 交叉校验、nonce 防重放（默认关） | 无 |
| 辅助层 | `lib/openaic.c` | parameters 的 JSON 解析/校验/pretty-print；base64url；max-concurrent 约束 | cJSON（vendored） |
| CLI | `cmd/openaic-tool` | 集成以上两层 | patched OpenSSL + libopenaic + cJSON |

## 验证流程（AIC_verify_cert）

1. 取 end-entity 证书的 AIC 扩展（`X509_get_ext_d2i(cert, NID_aic, ...)`）。
   - 无 AIC：`AIC_VERIFY_REQUIRE` 未置位 → 返回 -1（跳过，视为通过）；
     置位 → 返回 0。
2. `AIC_validate()`：字段级约束（长度 / nonce 32 / lifetime 范围 /
   能力数量 / DA 必填 / constraint schemeId 白名单）。失败 → 0。
3. `AIC_VERIFY_REPLAY`（可选，默认关）：对 `da.nonce` 做防重放检查，
   需外部提供 `AIC_REPLAY_CTX`。重复 → 0。
4. `AIC_VERIFY_CHECK_SPKI`（默认开）：在 `untrusted`（及 verify 时的
   chain/untrusted）中按 `principalUid.keyHash == SHA-256(SPKI)` 查找
   **principal（用户）证书**。找不到 → 0。
5. `AIC_VERIFY_VERIFY_DA`（默认开）：重建 `DelegationAuthTBS`（字段序/标签
   严格对应 types），用 principal 证书公钥按 `signatureAlgorithm` OID 验签。
   失败 → 0。

### DA 版本协商（types v0.6.0）

`AIC_verify_da_ex()` 按 AIC 的 `version` 字段协商 `DelegationAuthTBS` 版本，
对应 `core.VerifyDelegationAuthorization`：

- **version 0 / 未指定** — 先试 v2（agent SPKI 取自已校验的终端证书），
  失败再回退 v1，兼容 v0.6.0 之前的旧证书。
- **version 1** — 仅 v1（旧 DER，无 `AgentKeyBinding`）。
- **version 2** — 仅 v2：TBS 尾部追加 `[1] EXPLICIT AgentKeyBinding`
  （`keyHash = SHA-256(agent SPKI)`）；无 agent SPKI 或 agent 密钥与签发
  时的绑定不一致 → fail-closed（防 agent 密钥替换）。
- **其它版本** — 拒绝。

## 签名算法分发

| OID | 验证方式 |
|-----|----------|
| rsaEncryption + SHA-256/384/512 | `EVP_DigestVerify`，RSA-PKCS1 |
| rsassaPss + SHA-256 | `EVP_PKEY_CTX` 设 `RSA_PKCS1_PSS_PADDING`，saltlen = digest |
| ecdsa-with-SHA256/384/512 | `EVP_DigestVerify`，ECDSA（ASN.1 签名） |
| Ed25519 | `EVP_DigestVerify`，无摘要（digest NULL） |
| id-ml-dsa-44/65/87 | `EVP_DigestVerify`，一次性验签、无摘要；密钥参数集必须与 OID 匹配，`AlgorithmIdentifier.parameters` 必须缺失 |
| Composite ML-DSA（RFC 10073） | ML-DSA 分量（label 作为 ML-DSA context）+ 传统分量（RSA-PSS/PKCS1、ECDSA、Ed25519 或 Ed448），严格 AND；SPKI 与签名 OID 必须一致，parameters 缺失 |
| 其他 | 拒绝 |

ML-DSA 与 Composite ML-DSA 使用 OpenSSL 3.5 原生 ML-DSA provider，openaic
不自行实现密码原语。Composite ML-DSA 主体公钥位于 X.509 SPKI，OpenSSL 3.5
无法将其解码为 `EVP_PKEY`；因此 `AIC_verify_cert()` 把主体原始 SPKI 传给
`AIC_verify_da_spki()`。较低层 `AIC_verify_da_ex()` 接受 `EVP_PKEY`，支持
classical、Ed25519 与纯 ML-DSA。

证书链验证也已扩展：`x509_vfy.c` 把签发者签名检查路由到
`AIC_verify_x509_cert_signature()`，`v3_purp.c` 将 Composite ML-DSA 签发者
SPKI 与主体签名算法匹配。因此 stock `X509_verify_cert()` / `openssl verify`
可以验证由 Composite ML-DSA CA 签发的证书；签发者 SPKI 直接从证书解析，
因为 OpenSSL 无法将其转换为 `EVP_PKEY`。

keyHash 交叉校验按 `principalUid.hashAlgo` 分派（省略默认 SHA-256），支持
SHA-256/384/512 与 SHA3-256/384/512 并校验精确输出长度；未知算法 fail-closed。
对 PQC 证书，哈希直接覆盖证书携带的 DER SubjectPublicKeyInfo（包括 ML-DSA 与
Composite ML-DSA 公钥）。

以下 AIC -03 策略开关均默认关闭：

- `AIC_VERIFY_CHECK_SPIFFE`：终端证书带 SPIFFE SAN URI 时，要求
  `AIC.agentId` 等于 URI 最后一段（兼容旧版完整 URI 精确匹配）。
- `AIC_VERIFY_REQUIRE_PQC`：要求 DA 签名、终端证书外层签名与 subject key、
  提供的 principal 证书外层签名与 subject key 均为 ML-DSA 或 Composite ML-DSA。
- `AIC_validate()` 同时执行 AIC -03 单层 profile：`DelegationDepthControl`
  （`chainDepth == 0`、0..255、`chainDepth <= maxDepth`）、未知 critical 扩展
  拒绝、`principalUid.keyHash` 精确长度、requestedLifetime 边界及 capability /
  constraint 长度限制。

## 验证策略

- 当前规范/签发流程默认 AIC 为 `critical=false`。
- 验证已接入 `X509_verify_cert()` / TLS 证书链验证：
  - **critical AIC** 自动强制验证（验证失败则失败）
  - **non-critical AIC** 在配置 AIC flags 时验证
  - 不含 AIC 的证书除非设置 `AIC_VERIFY_REQUIRE` 否则保持接受
- `X509_V_FLAG_IGNORE_CRITICAL` 不能绕过 AIC 验证失败。
- `aic_verify_cb()` 保留为兼容性 no-op。

对不含 AIC 的证书，除非显式要求 AIC，否则 OpenSSL 原有验证行为不变。

为 non-critical AIC 启用（或附加策略 flags）：

```c
#include <openssl/x509_vfy.h>
#include <openssl/aic.h>

/* 方式 A：X.509 / TLS 链验证（推荐） */
X509_VERIFY_PARAM_set_aic_flags(X509_STORE_CTX_get0_param(ctx),
                                AIC_VERIFY_DEFAULT | AIC_VERIFY_REQUIRE);
/* TLS：SSL_CTX_set_aic_verify(ctx_ssl, AIC_VERIFY_DEFAULT); */

/* 方式 B：直接调用（不依赖 X509_STORE_CTX） */
AIC_VERIFY_OPTS opts = { .flags = AIC_VERIFY_DEFAULT };
int rc = AIC_verify_cert(agent_cert, untrusted, &opts);
```

## nonce 防重放（anti-replay）

规范要求 nonce 为 32 字节随机数，用于防止 DA 重放。防御模型：

- 新鲜性由 CA 侧"签发前发出 nonce 挑战"保证（`core` serve 层）；
- 本钩子的 `AIC_REPLAY_CTX` 提供会话级一次性检查（默认关闭，避免在无状态
  验证场景误伤）。

已知限制（Known limitations）：

- 防重放上下文是进程内、一次性的，不提供跨重启或跨副本的全局唯一性保证。
  需要跨进程去重的部署，应在本钩子之前自行实现 nonce 存储（如 TTL + LRU）。
- 本钩子不校验 `da.timestamp` 与验证方本地时钟的偏差；要求时间新鲜性的
  验证方应在网关/策略层强制检查。

## 安全边界与不做的事

- AIC 扩展钩子**默认关闭**，它是"授权证据"，不是信任锚。补丁确实为
  Composite ML-DSA 证书扩展了 OpenSSL 的链签名验证
  （`AIC_verify_x509_cert_signature()`），但不会要求链上某个位置必须有 AIC。
  若需要"链上某证书强制 AIC-critical"，由调用方（如网关/代理）
  在回调里对对应位置证书调用 `AIC_verify_cert` 决定。
- `parameters` 的 JSON 校验只做**结构**校验（max-concurrent 的 `{"max":N}`），
  不做权限决策；权限判定由上层依据 `FullID = schemeId:capabilityId` 执行。
- 防重放默认关闭且为进程内一次性；不要把会话级防重放当作全局唯一性保证。
