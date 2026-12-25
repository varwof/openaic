# Static PQC test fixtures

The two brainpool Composite ML-DSA vectors are generated with BouncyCastle
1.86 (Java), because the Go reference implementation (`types/composite.go`)
does not implement brainpool curves.

`test/vectors/main.go` copies `*.pem` from this directory into the generated
vector directory, and `test/aic_ext_test.c` verifies both the good and
tampered DA signatures.
