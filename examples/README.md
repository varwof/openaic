# Examples

Build:

```sh
make examples
```

Verify an AIC certificate directly:

```sh
./build/example-verify-cert test/vectors/out/aic-good.pem test/vectors/out/user-principal.pem
```

TLS handshake with AIC verification:

```sh
./build/example-tls-aic test/vectors/out/aic-good.pem test/vectors/out/aic-good-key.pem test/vectors/out/user-principal.pem
```
