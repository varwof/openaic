# Cross-language interop corpora

These fixtures are shared with the Java and .NET SDKs (Apache-2.0):
`pqc-interop.json` and `composite-interop.json` are produced by Go/.NET,
and `clc-differential-fuzz.json` is the Go `register/semantics` differential
corpus (CLC-1.20). They are vendored here so the C SDK can verify the same
cross-language matrix without requiring sibling checkouts. The CI
`sdk-interop` job additionally checks out `varwof/aic-lib-java` and
`varwof/aic-lib-dotnet` and validates these corpora plus openaic/Go-generated
AIC certificate/DA vectors with the real Java/.NET SDK implementations.
