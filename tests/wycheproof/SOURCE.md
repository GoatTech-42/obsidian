# Vendored Wycheproof test vectors

Upstream: https://github.com/C2SP/wycheproof
Commit: c0cfeee0654850a5f407628a00381e6e685227cd (2026-11-29)
License: Apache-2.0 (see LICENSE in this directory, copied unmodified from upstream)

Files copied unmodified from `testvectors_v1/`:

- aes_gcm_test.json
- xchacha20_poly1305_test.json
- hmac_sha256_test.json
- hkdf_sha256_test.json

Only the files for primitives that src/lib.rs calls are vendored. Mode 0 (the
HMAC-SHA256 stream + HMAC envelope) is Obsidian's own construction and has no
Wycheproof vectors.
