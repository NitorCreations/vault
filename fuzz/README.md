# nitor-vault-fuzz

Coverage guided fuzz targets for the `nitor-vault` Rust library,
run with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) on the nightly toolchain.
The crate is its own workspace, so the stable workspace builds never compile it.
The targets exercise only the pure `crypto` and `Value` code and never call AWS.

| Target               | What it checks                                                                                      |
|----------------------|-----------------------------------------------------------------------------------------------------|
| `decrypt`            | Decrypting arbitrary data keys, ciphertexts, and metadata never panics, and decrypted data re-encrypts identically |
| `encrypt_round_trip` | Every encrypted value decrypts back to the same bytes, and any changed ciphertext or metadata byte fails |
| `value_base64`       | `Value` keeps its bytes, base64 decoding of arbitrary text never panics, and binary values round trip |

The property tests in `rust/tests/vault_property_tests.rs` check the same properties on every `cargo test`.
Fuzzing explores much further from the same starting point.

```shell
rustup toolchain install nightly
cargo install --locked cargo-fuzz

cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run decrypt -- -max_total_time=300
```

`./fuzz.sh` at the repository root runs every target for 30 seconds, see `./fuzz.sh -h`.

A crash is saved under `artifacts/<target>/`.
Replay it with `cargo +nightly fuzz run <target> artifacts/<target>/<file>`,
then turn the input into a unit test in `rust/src/` and fix it there.
The `corpus`, `artifacts`, and `coverage` directories are not committed.
