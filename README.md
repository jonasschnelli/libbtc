<img src="https://libbtc.github.io/images/libbtc/logo@2x.png" alt="libbtc logo" style="width:64px;"/>

libbtc – a fast, clean and small Bitcoin C library
==================================================

What is libbtc?
---------------

libbtc is a small and portable C library for Bitcoin keys, addresses, scripts, transactions and signing. Its core needs nothing but a C library. A P2P client and a wallet are available as separate, experimental add-ons for research.

| Part | Status | Dependencies |
|---|---|---|
| `libbtc`, the core | Stable, but the API still changes between versions | none ([libsecp256k1](https://github.com/bitcoin-core/secp256k1) is included as a git subtree) |
| `libbtc_net`, P2P and SPV client | **Experimental.** It checks the proof of work and the transactions of every block. [What is missing](SECURITY_REVIEW.md#08-the-network-client) | [libevent](https://github.com/libevent/libevent) |
| `libbtc_wallet` | **Experimental, not for real funds.** It can only receive. The master key can be encrypted with a password. See [doc/wallet.md](doc/wallet.md) | none, or [SQLite](https://sqlite.org) if you want its format too |
| `bitcoin-wallet`, an app | **Experimental, not for real funds.** Receives bitcoins, and finds them in the blocks of the P2P network. Its key can have a password. See [doc/wallet.md](doc/wallet.md) | libevent |
| `bitcointool` and other tools | Examples | |

The experimental parts are off by default, and each of them has its own directory: `net/`, `wallet/` and `apps/`. Everything else is the core. [SECURITY_REVIEW.md](SECURITY_REVIEW.md) lists the known problems.

Features
--------

* Private and public keys, WIF
* ECDSA signing and verification, including recoverable signatures, with libsecp256k1
* Schnorr signatures and x-only public keys (BIP340), tagged hashes, key tweaking, script trees and control blocks for Taproot (BIP341)
* BIP32 hierarchical deterministic keys
* Addresses: P2PKH, P2SH-P2WPKH, P2WPKH and P2TR (Taproot without scripts, BIP86) from a key. All types, including P2WSH and future versions of SegWit (Bech32 and Bech32m), from and to an output script
* Transactions: create, parse, serialize, get the weight and the virtual size, and calculate the signature hash (original, SegWit version 0, and Taproot with BIP341 and BIP342)
* Signing of P2PKH, P2WPKH and P2SH-P2WPKH inputs, and of P2TR inputs with the key (BIP341) or with a script (BIP342). For other legacy scripts, such as multisig, libbtc calculates the signature, but doesn't assemble the input
* A transaction builder: from inputs, outputs and a fee rate to the signed transaction, with the change and with limits for the fee
* Scripts: parse, build and find out the type
* SHA-256 (with the CPU instructions of x86_64 and arm64), SHA-512, HMAC and RIPEMD-160, ported from Bitcoin Core
* Encryption with ChaCha20-Poly1305 (RFC 8439), also ported from Bitcoin Core
* Keys from passwords with scrypt (RFC 7914), and PBKDF2 for standards that need it

### What is missing

A complete library for the same purpose would also have these parts. The list compares libbtc with the building blocks of Bitcoin Core and with what wallet libraries usually offer:

| Area | Missing |
|---|---|
| Taproot | Functions that build common scripts, for example for multiple signers. The application writes the script itself. `bitcointool` can only spend Taproot outputs without scripts |
| Script signing | Complete inputs for multisig, P2WSH, P2SH-P2WSH and P2SH with any redeem script. SegWit scripts need `btc_tx_sighash`, and the witness has to be assembled by the application |
| ECDSA signing | Verifying each new signature as a protection against hardware faults, smaller signatures (low R), a protocol against leaking keys through the nonce (anti-exfil) |
| Partially signed transactions | PSBT version 0 and 2 (BIP174, BIP370), with the fields for Taproot (BIP371) and MuSig2 (BIP373) |
| Descriptors | Output descriptors (BIP380 to BIP387), Miniscript (BIP379) |
| Multiple signers | MuSig2 (BIP327) |
| Keys and backups | Seed words (BIP39), derived entropy (BIP85), encrypted keys (BIP38), WIF of uncompressed keys (refused on purpose) |
| Signed messages | "Bitcoin Signed Message" |
| Addresses and scripts | A function that builds the script of a P2WSH output, recognizing `OP_RETURN` and P2A outputs |
| Transactions | A cache for `btc_tx_sighash` when the application signs SegWit scripts of many inputs (`btc_tx_sign_input_prevouts` has one) |
| Blocks | Merkle root and merkle proofs, checking the proof of work, compact block filters (BIP158) |
| Cryptography | ECDH, HKDF, SipHash |
| Network formats | Encrypted transport (BIP324), `addrv2` (BIP155) |
| Networks | Signet, testnet4 |

libsecp256k1 in `src/secp256k1` already contains MuSig2, ECDH and the key exchange of BIP324, but libbtc doesn't enable these modules yet.

Not planned: a full node, a mempool or a script interpreter.

Facts
-----

| | | Details |
|---|---|---|
| Size | 1.40 MB of code and tables, or about 160 KB with the `small` profile. A program that derives a key and signs a transaction needs 103 KB | [doc/benchmarks.md](doc/benchmarks.md) |
| Memory | Signing a transaction with one input takes about 2.8 KB of stack and 0.8 KB of heap for SegWit, and 5.8 KB of stack and 0.7 KB of heap for Taproot | [doc/benchmarks.md](doc/benchmarks.md) |
| Speed | 15 µs to sign and 24 µs to verify (AMD Ryzen 7 7700) | [doc/benchmarks.md](doc/benchmarks.md) |
| Tests | The unit tests execute 95% of the lines and 89% of the branches of the core. They include the official vectors of BIP32, BIP86, BIP143, BIP340, BIP341, BIP350, BIP386, BIP387, NIST, RFC 4231, RFC 7914 and RFC 8439, the Taproot data in the PSBTs of BIP371 and BIP373, and the addresses, private keys and Taproot spends of Bitcoin Core's tests. See [the Taproot vectors](doc/testing.md#test-vectors-for-taproot) | [test/](test/) |
| Fuzzing | Nine targets for everything that reads foreign data in the core and from the P2P network, for the transaction builder, and for the file of the wallet | [doc/fuzzing.md](doc/fuzzing.md) |
| Portability | C99 without compiler extensions. Linux, macOS, Windows (MinGW), the BSDs and WebAssembly, 32 and 64 bit, little and big endian | [doc/architecture.md](doc/architecture.md#platforms) |
| CI | Linux (x86-64, arm64, 32 bit and big endian), Windows, FreeBSD and WebAssembly on every push, macOS once a day. ASan, UBSan and Valgrind, which also checks for memory leaks | [ci.yml](.github/workflows/ci.yml), [macos.yml](.github/workflows/macos.yml) |

Known limits: libbtc ends the process if it runs out of memory, unless you provide your own allocator. It has not been used on a microcontroller yet, see [Platforms](doc/architecture.md#platforms).

Documentation
-------------

* [doc/building.md](doc/building.md): how to build and install libbtc, all options, and cross-compiling
* [doc/tools.md](doc/tools.md): `bitcointool` and the other command line tools, with examples
* [doc/testing.md](doc/testing.md): the tests, and what they can't check
* [doc/transactions.md](doc/transactions.md): how to create and sign a transaction
* [doc/taproot.md](doc/taproot.md): Taproot addresses, and how to spend with the key or with a script
* [doc/network.md](doc/network.md): how to download blocks with `libbtc_net` (experimental)
* [doc/migration.md](doc/migration.md): what changed for existing users
* [doc/architecture.md](doc/architecture.md): the parts, how to link them, which functions to use, what the libraries need from the system, and the supported platforms
* [doc/wallet.md](doc/wallet.md): what the wallet does, what is in its file, and what it can't do yet
* [doc/regtest-walkthrough.md](doc/regtest-walkthrough.md): from the first key to the last spend with the command line tools, checked by Bitcoin Core
* [doc/benchmarks.md](doc/benchmarks.md): speed, memory and size, and how they are measured
* [doc/fuzzing.md](doc/fuzzing.md): how the fuzz targets work, and what they don't cover
* [doc/code-style.md](doc/code-style.md): the code style, and how to format your changes with `contrib/format.sh`
* [SECURITY_REVIEW.md](SECURITY_REVIEW.md): the findings of a review, and their status

Use of AI
---------

This project uses [Claude](https://claude.com) Opus 5.6 or newer, to write and review code, update documentation and for security reviews and code style.

License
-------

libbtc is released under the terms of the MIT license, see [COPYING](COPYING). Some files come from other projects and name their authors at the top.
