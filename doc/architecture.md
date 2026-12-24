# Architecture

libbtc is three libraries, a few example tools and an app. This document explains where the borders are, why they are there, and how to use the parts.

## The parts

```
   bitcointool   bitcoin-wallet   bitcoin-send-tx, bitcoin-spv
        |          |       |          |
        |          |       +-------+  |
        |          v               v  v
        |      btc_wallet          btc_net  ------> libevent
        |          |  \- - > SQLite   |          (only with WITH_SQLITE=ON)
        |          |                  |
        v          v                  v
   +------------------------------------------+
   |                   btc                    |
   |  keys, addresses, scripts, transactions, |
   |  signing, hashes, serialization          |
   |        (libsecp256k1 is part of it)      |
   +------------------------------------------+
                       |
                       v
                   C library
```

| Library | CMake target and option | Status | Depends on | What to expect |
|---|---|---|---|---|
| `libbtc` | `btc`, always built | stable | the C library | Reviewed, fuzzed, tested with the official vectors of the BIPs |
| `libbtc_net` | `btc_net`, `WITH_NET=ON` | **experimental** | `btc`, libevent | Checks everything a peer sends, tested against malicious peers. New and not used much yet. The API is going to change |
| `libbtc_wallet` | `btc_wallet`, `WITH_WALLET=ON` | **experimental** | `btc`. SQLite only with `WITH_SQLITE=ON` | **Not for real funds.** It can only receive. New, and not used much yet. See [wallet.md](wallet.md) |

Three rules keep the parts independent:

1. **The core knows nothing about the other two.** Nothing in `src/` includes a header of `btc_net` or `btc_wallet`, or has `#ifdef WITH_NET`. The core contains exactly the same code, whether the other two are built or not. It can even be built and tested if the directories `net/` and `wallet/` are deleted, and CI does that.
2. **`btc_net` and `btc_wallet` don't know each other.** An application connects them: the block scanner of `btc_net` calls a callback for every block, and the wallet has a function that takes its header and its transactions. [sync.c](../apps/spv-wallet/sync.c) does that.
3. **The example tools use only the public API.** So they also show how to use it.

### Directories

The core is the product, so it is at the top. Each of the other parts has a directory with everything that belongs to it:

```
include/btc/ src/ tools/ test/ fuzz/ bench/      the core and bitcointool
net/     include/btc/ src/ tools/ test/ fuzz/    btc_net, bitcoin-send-tx and bitcoin-spv
wallet/  include/btc/ src/ test/ fuzz/           btc_wallet
apps/                                            programs that connect the parts: bitcoin-wallet
contrib/ doc/                                    for all parts
```

For an application, all headers are in `<btc/...>`, no matter which part they belong to. `test/` and `fuzz/` also have a few files that the tests of all parts share.

**What may be added to the core:** code without input and output, without stored state, and without other libraries. What a program doesn't use isn't linked into it, so more functions don't make small programs larger. Sockets, files and databases don't belong there.

**Where a program belongs:** in the directory of the highest part that it needs. `bitcointool` only needs the core. `bitcoin-spv` needs the core and `btc_net`, so it is in `net/tools/`. A program that connects `btc_net` and `btc_wallet`, like `bitcoin-wallet`, is an app.

### Why the experimental parts are off by default

A default setting is a recommendation. [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) lists what is still open in the networking and wallet code:

* The network client was rewritten in large parts. It checks the proof of work and the transactions of every block, but it only finds its peers with DNS seeds, and [some other things](../SECURITY_REVIEW.md#08-the-network-client) are missing.
* **The wallet is new.** Nobody has reviewed it yet, and it can't spend. The master key is only encrypted if the user wants a password.

Whoever wants to sign a transaction shouldn't get this code without asking for it. It also adds the only external dependencies.

### Why one repository

The parts could also have their own repositories. But the API of the core still changes, and such a change often needs one in the other parts too. In one repository, that is one commit with one run of the tests. Separate repositories start to make sense when the API of the core has been stable for some releases, and a part has its own maintainer or its own releases.

### Why separate libraries, and not one library with options

With one library, `libbtc.a` could contain anything from "only the core" to "everything", depending on how it was built. An application couldn't rely on `-lbtc`, and the claim "the core has no dependencies" couldn't be checked. Now the linker checks it: the core contains no reference to `btc_net`, `btc_wallet`, libevent or SQLite, otherwise `bitcointool` wouldn't link in a default build.

## What the core uses from the system

A library that should run on small devices and inside other programs has to be modest. These are all external symbols of `libbtc.a` (Linux x86_64, GCC 12, default options):

| Purpose | Functions | Comment |
|---|---|---|
| Memory | `malloc`, `calloc`, `realloc`, `free` | Can be replaced with `btc_mem_set_mapper` |
| Random numbers | `getrandom`, `getentropy` or `BCryptGenRandom` | Without these functions, or if the option `RANDOM_DEVICE` is set, it reads a device with `open`, `fstat`, `read` and `close`. Can be replaced with `btc_rnd_set_mapper` |
| Strings and memory blocks | `memcpy`, `memcmp`, `strlen`, ... | |
| Out of memory | `fprintf`, `exit` | See below |
| Errors in the use of libsecp256k1 | `fprintf`, `abort` | Only after a bug in the caller or broken hardware |

To repeat the measurement:

```
nm build/libbtc.a | awk '/ U /{print $2}' | sort -u > undefined
nm build/libbtc.a | awk '/ [TDRBVW] /{print $3}' | sort -u > defined
comm -23 undefined defined
```

**Known gap: the core ends the process when it runs out of memory.** The default allocator in [memory.c](../src/memory.c) prints a message and calls `exit`. This is safe (a failed allocation is never used), but a library shouldn't make that decision. A custom allocator can handle the situation in its own way, for example with `longjmp` or a reset of the device. It must not return `NULL`, because many functions can't report that. Changing this means that every function that allocates needs a way to report an error. It is tracked as L-8 in the security review.

## Platforms

libbtc is written in C99 and compiled without compiler extensions (`-std=c99`). The public headers also work in C11, C17, C23 and C++11 or newer.

| Platform | Status |
|---|---|
| Linux, x86_64 and arm64 | The core and networking are tested in CI |
| Linux, 32 bit and big endian (s390x) | The core is tested in CI |
| macOS, arm64 | The core and networking are tested in CI once a day, not on every push |
| Windows, MinGW-w64 | The core is tested in CI. Networking isn't supported, and neither is `bitcoin-wallet`. Nobody has tested Visual Studio |
| FreeBSD | The core is tested in CI |
| WebAssembly (WASI) | The core is tested in CI, see below |
| NetBSD, OpenBSD | Only compiled, not tested. NetBSD has no `getopt_long_only`, so build with `-DWITH_TOOLS=OFF` there |
| Microcontrollers | Not supported yet. [random.c](../src/random.c) needs `open`, `fstat` and `read`, even if the application provides its own random numbers and allocator. Without an operating system, they can be empty functions that return an error |

The wallet is tested wherever the core is, except for WebAssembly and OpenBSD/NetBSD. On Windows, the path of its file must only contain ASCII characters.

### Rules for portable code

* **Byte order:** everything that leaves the process, such as hashes, transactions, messages and files, has a fixed byte order. Use `ser_u32` and similar functions, or `write_le32` and `read_le32` of [crypto_common.h](../src/crypto_common.h). They work with shifts, so they don't need to know the byte order of the CPU. Never copy an integer with `memcpy` or `&value`. This works on your computer and fails on another one.
* **Functions of the system:** Linux hides everything that isn't part of C99. A file that needs POSIX functions starts with `#define _DEFAULT_SOURCE 1`, before the first `#include`. Without it, constants like `O_CLOEXEC` can be missing without an error.
* **Windows:** check `_WIN32`. `WIN32` is missing in strict C99.
* **Booleans:** use `bool` and don't compare with `true`.

### WebAssembly

With the [WASI SDK](https://github.com/WebAssembly/wasi-sdk) and Node.js, from the root directory of libbtc:

```
cmake -S . -B build-wasm -DWITH_TOOLS=OFF \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/wasi-sdk/share/cmake/wasi-sdk-p1.cmake \
  -DCMAKE_CROSSCOMPILING_EMULATOR="node;--no-warnings;$PWD/test/run_wasi.mjs"
cmake --build build-wasm -j
ctest --test-dir build-wasm --output-on-failure
```

The random numbers come from `getentropy`, which the runtime has to provide: the function `random_get` of WASI. If it is missing, `btc_ecc_start` returns `false`. The application can use a source of its own **before** it calls `btc_ecc_start`:

```c
static void random_init(void) {}

static bool random_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    return my_random_function(buf, len); /* true only if all bytes are random */
}

const btc_rnd_mapper mapper = {random_init, random_bytes};
btc_rnd_set_mapper(mapper);
if (!btc_ecc_start())
    return false;
```

## Using the libraries

With pkg-config. The networking and wallet packages pull in the core:

```
cc app.c $(pkg-config --cflags --libs libbtc)
cc app.c $(pkg-config --cflags --libs --static libbtc_net)      # static libraries: adds libevent
cc app.c $(pkg-config --cflags --libs libbtc_net libbtc_wallet) # shared libraries
```

As a part of another CMake project. Include paths and dependencies come with the targets:

```cmake
add_subdirectory(libbtc)
target_link_libraries(app PRIVATE btc)      # or btc_net, btc_wallet
```

The order matters for static libraries without these tools: `-lbtc_net -lbtc_wallet -lbtc -levent_core`, users before the libraries they use. With `WITH_SQLITE=ON`, add `-lsqlite3` at the end.

## Which functions to use

The core has functions for simple and for unusual tasks. Start with the first ones, and only go further down if they don't fit:

| Level | Headers | For |
|---|---|---|
| Complete tasks | `txbuilder.h`, `address.h`, `btc_hdnode_generate` and `btc_hdnode_derive` in `bip32.h`, `btc_tx_from_hex`, `btc_tx_to_hex`, `btc_txid_from_hex` and `btc_txid_to_hex` in `tx.h` | Applications that create keys and addresses, and pay |
| Building blocks | `tx.h`, `script.h`, `taproot.h`, `ecc_key.h`, `bip32.h`, `base58.h`, `segwit_addr.h` | Own scripts, other hash types, everything with more than one signer |
| Primitives | `ecc.h`, `hash.h`, `chacha20poly1305.h`, `scrypt.h`, `pbkdf2.h`, `serialize.h`, `cstr.h`, `vector.h` | Protocols that libbtc doesn't know |

The functions for complete tasks only use public functions of the levels below, so an application can always replace one of them by its own code. They have a few rules in common:

* The result is a `btc_error` (`error.h`), and `BTC_OK` is 0. `btc_error_to_str` returns a text for it.
* Outputs come last, and a buffer has its size next to it. After an error, outputs are empty or `NULL`.
* Nothing is printed, and nothing is stored between two calls, except in the builder. Private keys are erased, also after an error.

### Creating a transaction

This spends one output, pays to an address, and sends the rest back:

```c
btc_tx* tx;
char* hex;
btc_txbuilder* builder = btc_txbuilder_new(&btc_chainparams_main);
btc_txbuilder_add_input(builder, txid, 0, 100000, my_address);        /* what the output is worth, and its address */
btc_txbuilder_add_output(builder, recipient, 60000);
btc_txbuilder_set_change(builder, my_change_address, 5000);           /* 5 satoshis per virtual byte */
btc_txbuilder_add_key(builder, &key);
btc_error error = btc_txbuilder_sign(builder, &tx);
btc_txbuilder_free(builder);
if (error) {
    fprintf(stderr, "%s\n", btc_error_to_str(error));
    return false;
}
if (btc_tx_to_hex(tx, &hex) == BTC_OK) {
    puts(hex);
    btc_free(hex);
}
btc_tx_free(tx);
```

* **Only the last result has to be checked.** The builder remembers the first error, and doesn't create a transaction after it.
* `btc_txbuilder_get_fee` returns the fee, the change and the size before anything is signed, so an application can show them to the user.
* The builder doesn't choose the inputs, and doesn't know if they are already spent. That is the task of a wallet.
* `btc_txid_from_hex` converts a transaction ID. The usual text shows the bytes in reverse order.
* The amounts have to come from a source that you trust, see [Signing](#signing). As a protection against mistakes, the builder refuses a fee of more than 0.1 BTC, or of more than 0.1 BTC per 1,000 virtual bytes, like Bitcoin Core. `btc_txbuilder_set_fee_limit` changes that.
* It signs inputs with a single key: P2PKH, P2SH-P2WPKH, P2WPKH, and P2TR without scripts. For everything else, `btc_txbuilder_create` returns the transaction without signatures, or use the functions of `tx.h`.

## Downloading a single block

`netblock.h` of `btc_net` gets one block, without a scan and independent of the SPV client:

```c
btc_block_fetcher* fetcher = btc_block_fetcher_new(&btc_chainparams_main, false);
btc_node_group_add_peers_by_ip_or_seed(fetcher->nodegroup, NULL); /* random nodes */
btc_block_fetcher_set_hash(fetcher, hash);
if (btc_block_fetcher_run(fetcher) == BTC_FETCH_OK)
    printf("%u transactions\n", (unsigned int)fetcher->block->txs->len);
btc_block_fetcher_free(fetcher);
```

* The hash proves that the block is the right one. The transactions are compared with the merkle root, and the witnesses with the commitment in the coinbase transaction.
* The hash has to come from a source you trust, for example from the headers of the SPV client: `headers_db->get_hash` returns the hash at a height.
* On mainnet, a height up to the last checkpoint is enough (`btc_find_checkpoints` and `btc_block_fetcher_set_height`). At most 20,160 headers, from one checkpoint to the next, prove which block it is.
* `btc_block_fetcher_run` returns after the download. An application that has its own event loop can't use it yet.

## Downloading many blocks

`blockscan.h` of `btc_net` downloads a list of blocks from four nodes at the same time, for example to search them for the transactions of a wallet. The list comes from the headers:

```c
btc_spv_client* client = btc_spv_client_new(&btc_chainparams_main, false, false);
client->headers_only = true;            /* and stop it in the callback sync_completed */
client->oldest_item_of_interest = time; /* start at the last checkpoint before */
btc_spv_client_load(client, "headers.db");
btc_spv_client_discover_peers(client, NULL);
btc_spv_client_runloop(client);
size_t count;
btc_chain_entry* blocks = client->headers_db->get_chain(client->headers_db_ctx, height, &count);

btc_block_scanner* scanner = btc_block_scanner_new(&btc_chainparams_main, false);
btc_node_group_add_peers_by_ip_or_seed(btc_block_scanner_get_nodegroup(scanner), NULL);
btc_block_scanner_set_blocks(scanner, blocks, count, on_block, NULL); /* on_block(ctx, position, block) */
enum btc_scan_result result = btc_block_scanner_run(scanner);
```

* `on_block` is called once per block, in the order of the list. The block was compared with its hash before, including the witnesses.
* A node that is too slow, sends something wrong or doesn't have a block is replaced. If all of them fail, `btc_block_scanner_run` returns an error, and the application can continue later with the next height.
* At most 16 blocks are in memory at the same time.
* The SPV client can download blocks itself, too. It uses one node at a time and doesn't remember which blocks the application already knows, so it is made for programs that wait for new blocks.

## Taproot

libbtc can create Taproot addresses and spend from them, with the key or with a script. The application writes the scripts itself. libbtc doesn't execute them, so it can't tell whether a signature is enough to spend an output.

| Header | Functions |
|---|---|
| `ecc_key.h`, `bip32.h` | `btc_pubkey_getaddr_p2tr` and `btc_hdnode_get_p2tr_address`: the address of a key without scripts (BIP86) |
| `taproot.h` | `btc_taproot_tweak_pubkey` and `btc_taproot_tweak_privkey`: from the internal key to the output key, with or without a Merkle root |
| `base58.h` | `btc_p2tr_addr_from_output_key`: the address of an output key |
| `ecc.h` | X-only public keys, Schnorr signatures (BIP340) and the tweaking of keys |
| `taproot.h` | `btc_taproot_merkle_root` and `btc_taproot_control_block`: from a list of scripts to the Merkle root and to the proof that a script belongs to it |
| `taproot.h` | `btc_taproot_verify_control_block`: check this proof |
| `tx.h` | `btc_tx_sign_input_prevouts`: sign an input of any type that needs a single key |
| `tx.h` | `btc_tx_sign_taproot_key`: sign an input with the key, if the output also has scripts |
| `tx.h` | `btc_tx_sign_tapscript` and `btc_tx_set_tapscript_witness`: create the signatures for a script, and put the witness together |
| `tx.h` | `btc_tx_sighash_taproot` and `btc_tx_sighash_tapscript`: the hash to sign, for the key (BIP341) and for a script (BIP342) |
| `tx.h` | `btc_tx_sighash_cache_init`: the part of these hashes that all inputs share, also those with SegWit version 0 |
| `taproot.h` | `btc_tapleaf_hash`: the hash of a script, which is part of the signature hash. If there is only one script, it is also the Merkle root |
| `taproot.h` | `btc_tapbranch_hash`: the hash of two branches, for trees with a part of which only the hash is known |
| `hash.h` | `btc_tagged_hash`: the hash function of BIP340, for other tags |

The first address of a wallet:

```c
btc_hdnode root, node;
char address[BTC_ADDRESS_MAX_SIZE];

btc_ecc_start();
if (btc_hdnode_deserialize(xprv, &btc_chainparams_main, &root) &&
    btc_hdnode_derive(&root, "m/86h/0h/0h/0/0", &node) == BTC_OK &&
    btc_hdnode_get_p2tr_address(&node, &btc_chainparams_main, address, sizeof(address)))
    puts(address);
btc_ecc_stop();
```

There are two different keys, and they are easy to mix up. The *internal key* belongs to the owner. The *output key* is in the address, and is the internal key after tweaking. `btc_pubkey_getaddr_p2tr` takes the internal key and tweaks it, `btc_p2tr_addr_from_output_key` takes the output key and doesn't change it. `btc_tx_sign_taproot_key` takes the private key of the internal key.

### Signing

A Taproot signature commits to the amounts and scripts of **all** outputs that the transaction spends, also for the inputs of other people. So the functions need a vector with one `btc_tx_out` for each input, in the same order. This example signs all inputs of a transaction with the same key. They can have different types: P2PKH, P2WPKH, P2SH-P2WPKH and P2TR without scripts (BIP86).

```c
bool sign_all(btc_tx* tx, const vector* spent_outputs, const btc_key* key)
{
    btc_tx_sighash_cache cache;
    if (!btc_tx_sighash_cache_init(&cache, tx, spent_outputs))
        return false;
    for (size_t i = 0; i < tx->vin->len; i++)
        if (btc_tx_sign_input_prevouts(tx, spent_outputs, &cache, i, key, SIGHASH_DEFAULT) != BTC_SIGN_OK)
            return false;
    return true;
}
```

* `SIGHASH_DEFAULT` only exists for Taproot. The other types get `SIGHASH_ALL`, which means the same.
* If a Taproot output has scripts, use `btc_tx_sign_taproot_key` with their Merkle root. The application has to know it, because the output doesn't show it.
* The cache is used for Taproot and for SegWit version 0. It can be `NULL` too. Then each signature calculates the shared hashes again, which is slow for a transaction with many inputs. After a change of the transaction or of the spent outputs, the cache has to be initialized again. Signatures don't count as a change.
* If the key doesn't belong to the output, both functions return `BTC_SIGN_NO_KEY_MATCH` and don't sign. `btc_tx_sign_input` returns the same result, but signs anyway.
* The scripts and amounts of the spent outputs have to come from a source that you trust, for example your own node. **A wrong amount can cost money.** A Taproot signature commits to all of them, so it is invalid if one is wrong. The other types don't have this protection: a P2WPKH or P2SH-P2WPKH signature only commits to the amount of its own input, and a P2PKH signature to no amount at all. If an output is worth more than you were told, such a signature can still be valid, and the difference is lost as a fee.

### Scripts

An output can have up to 2^128 scripts in a tree, and only the one that is used becomes public. The tree is a list of the scripts from left to right with their depths. This is a tree with two scripts, and the output for it:

```c
btc_tapleaf leaves[] = {
    {1, BTC_TAPSCRIPT_LEAF_VERSION, script_a},
    {1, BTC_TAPSCRIPT_LEAF_VERSION, script_b},
};
uint256 merkle_root;
uint8_t output_key[32];
if (!btc_taproot_merkle_root(leaves, 2, merkle_root) ||
    !btc_taproot_tweak_pubkey(internal_key, merkle_root, output_key, NULL) ||
    !btc_p2tr_addr_from_output_key(output_key, &btc_chainparams_main, address))
    return false;
```

If nobody should be able to spend with the key, use `btc_taproot_unspendable_key` as the internal key.

To spend the output with `script_a`, which is `<x-only public key> OP_CHECKSIG` here:

```c
uint256 leaf_hash;
cstring* signature = cstr_new_sz(65);
cstring* control_block = cstr_new_sz(65);
vector* stack = vector_new(1, NULL);
vector_add(stack, signature);
bool ok = btc_tapleaf_hash(BTC_TAPSCRIPT_LEAF_VERSION, script_a, leaf_hash) &&
          btc_tx_sign_tapscript(tx, spent_outputs, NULL, 0, key, leaf_hash, BTC_TAPSCRIPT_NO_CODESEPARATOR,
                                SIGHASH_DEFAULT, signature) == BTC_SIGN_OK &&
          btc_taproot_control_block(leaves, 2, 0, internal_key, control_block) &&
          btc_tx_set_tapscript_witness(tx, spent_outputs, 0, stack, script_a, control_block);
vector_free(stack, true);
cstr_free(control_block, true);
cstr_free(signature, true);
```

* The key in a script isn't tweaked. `btc_tx_sign_tapscript` doesn't check if the script contains it.
* If a script needs several signatures, each signer calls `btc_tx_sign_tapscript` with an own copy of the transaction. One of them puts all signatures into the stack. The last item is on the top, so the signature for the **first** key in the script comes **last**. Signers of a script with `OP_CHECKSIGADD` who don't sign get an empty item.
* `btc_tx_set_tapscript_witness` only accepts a control block that belongs to the output. It doesn't check the signatures.
* `btc_taproot_merkle_root` and `btc_taproot_control_block` need about 4 KB of stack, because a tree can be 128 levels deep.

## Changes for existing users

These changes break the API or the build of an application. They are collected for version 0.2.

| Before | Now |
|---|---|
| A plain `cmake` build contained networking and wallet | Add `-DWITH_NET=ON -DWITH_WALLET=ON` |
| `-lbtc` for everything | `-lbtc_net` and `-lbtc_wallet` in front of `-lbtc` |
| `<btc/tool.h>` (`gen_privatekey`, `hd_derive`, ...) | Not part of the library any more. These were helpers for `bitcointool`, one of them printed to stdout. Use `ecc_key.h`, `address.h` and `bip32.h`, [bitcointool.c](../tools/bitcointool.c) shows how |
| `safe_malloc` | `btc_malloc`, which can use a custom allocator |
| `btc_file_commit`, `btc_get_default_datadir`, `btc_btree_tdestroy`, `btc_cheap_random_bytes`, `deser_varlen_file`, `deser_varlen_from_file`, `BTC_VARLEN_MAX_SIZE` | Not part of the library any more. Only the other two libraries used them, and have their own now. `btc_random_bytes` and `deser_varlen` remain |
| `<btc/aes256_cbc.h>`, `<btc/ctaes.h>` | Removed. No part of the library used AES, and CBC doesn't protect data against changes. Use [ctaes](https://github.com/bitcoin-core/ctaes) or libsodium |
| `<logdb/*.h>` | Removed, see [liblogdb](https://github.com/liblogdb/liblogdb) |
| `WITH_LOGDB` | Removed |
| `btc_bool`, a `uint8_t` | `bool` of `<stdbool.h>`. Replace the name, and compile the application again, because parameters are passed differently. A pointer to an `uint8_t` isn't accepted any more. Callbacks, such as those of `btc_rnd_mapper`, must return `bool` |
| `btc.h` defined `true` and `false` | They come from `<stdbool.h>` |
| `btc_tx_new()` and other functions without parameters accepted any arguments | The compiler reports an error |
| `<btc/portable_endian.h>` (`htole32`, `be64toh`, ...), which `serialize.h` included | Removed. On Windows, `serialize.h` doesn't include `winsock2.h` any more either. Use the functions of your system, or shifts like in [crypto_common.h](../src/crypto_common.h) |
| `btc_script_classify` returned `BTC_TX_NONSTANDARD` for a Taproot output | It returns the new type `BTC_TX_WITNESS_V1_TAPROOT`. The other values are the same as before |
| `btc_tx_sign_input` returned a useless ECDSA signature for a Taproot output | It returns `BTC_SIGN_UNKNOWN_SCRIPT_TYPE` and doesn't sign |
| `btc_script_copy_without_op_codeseperator` | `btc_script_copy_without_op_codeseparator` |
| `BTC_MIN`, `BTC_MAX`, `VARINT_LEN`, `MAX_SCRIPT_SIZE`, `OP_SMALLINTEGER`, `OP_PUBKEYS`, `OP_PUBKEYHASH`, `OP_PUBKEY` | Removed, nothing used them |
| Shared libraries also exported internal functions and those of libsecp256k1 | They only export the functions of the public headers. Link to libsecp256k1 if you use it. On Windows, an application that uses the DLL needs `-DLIBBTC_SHARED`, which CMake and pkg-config add. The address of `btc_chainparams_main` isn't a constant then, so it can't be used in the initializer of a `static` variable |
| `ser_varlen` and `btc_ripemd160` took an `uint32_t`, `btc_pubkey_verify_sig` an `int` | `uint64_t` and `size_t`. Longer values were cut off before |
| `utils_hex_to_uint8`, `utils_uint8_to_hex`, `utils_clear_buffers` | Removed. They used the same buffer for all callers, so they weren't thread-safe, and secrets stayed in it. Use `utils_hex_to_bin` and `utils_bin_to_hex` with a buffer of your own |
| Random numbers came from the device `/dev/urandom` | They come from a function of the system. An existing build directory keeps using the device until you pass `-DRANDOM_DEVICE=`. Windows needs `-lbcrypt` instead of `-ladvapi32` |
| `cstr_compare` compared signed bytes on some platforms | It always compares unsigned bytes, like `memcmp` |
| `btc_script_op_free` only freed the data of an operation | It frees the operation too, like all other functions with this name. `NULL` is allowed |
| `btc_tx_in_copy` and `btc_tx_out_copy` leaked the old content of the destination | They free it, so the destination has to be initialized, for example with `btc_tx_in_new` or zeros |
| `bitcointool` printed no Taproot address | `pubfrompriv`, `addrfrompub`, `hdprintkey` and `hdderive` print an additional line with it, which matters if a script reads the output |
| `bitcointool -c sign` always printed the hash of the original algorithm | It prints the hash that gets signed, which is a different one for P2WPKH and P2SH-P2WPKH. Without the private key, the one of P2SH is unknown |
| `bitcointool -c sign` printed a hash for a Taproot script (`-s`) | It returns an error, use `--prevouts` |

These changes only concern `libbtc_net`:

| Before | Now |
|---|---|
| `btc_spv_client_discover_peers` returned nothing, `btc_node_group_add_peers_by_ip_or_seed` almost always true | Both return false if there is no usable address |
| The strings of `btc_get_peers_from_dns` were freed with `free` | They need `btc_free` |
| An address without a port couldn't be used | It gets the default port of the chain |
| `btc_node.addr` was a `struct sockaddr`, IPv4 only | `struct sockaddr_storage`. `btc_node_get_ipport` writes it as text |
| `parse_cmd_cb` and `postcmd_cb` got the rest of the receive buffer | They get exactly the payload of one message. Messages before the end of the handshake aren't passed on to `postcmd_cb`, except for `version` and `verack` |
| `btc_node_missbehave`, `NODE_MISSBEHAVED` | `btc_node_misbehave`, `NODE_MISBEHAVED` |
| `btc_node_misbehave` only disconnected the node | It also connects to another one if necessary |
| The SPV client reported a transaction as soon as it arrived | Only after the complete block was checked. The new callback `block_connected` is called before |
| `bitcoin-spv` and the SPV client printed blocks to stdout | Only `bitcoin-spv` does. The library writes nothing except for the log |
| `<btc/headersdb_file.h>` contained the functions of the database | Only `btc_headers_db_interface_file`. The interface in `headersdb.h` has changed (a backend of your own also needs `get_hash`, `get_chain` and `get_start_height`), the file format hasn't |
| Up to three times `desired_amount_connected_nodes` stayed connected | The surplus is closed as soon as enough nodes have completed the handshake. These nodes are used again if another one fails |
| `btc_checkpoint` and `btc_mainnet_checkpoint_array` were in `<btc/chainparams.h>` and `libbtc` | In `<btc/checkpoints.h>` and `libbtc_net` |
| `NULLHASH`, `MSG_TYPE_MASK` | Removed |
| `bitcoin-spv --timeout` had no effect | Removed |

`libbtc_wallet` was rewritten. No function and no file of the old one can be used any more. The old wallet couldn't read its own files reliably, so there is no conversion. Its master key is at the beginning of the file as text (`xprv...`), and its keys had the path `m/i`.

A `wallet.db` from before the encryption of the master key is refused too, and stays unchanged. Its table `secrets` contains the master key as text, which `btc_wallet_create_from_key` accepts.

`btc_wallet_create` and `btc_wallet_create_from_key` have a new parameter for the [format of the file](wallet.md#the-file). `BTC_WALLET_FORMAT_LOGDB` is the default for new wallets, `BTC_WALLET_FORMAT_SQLITE` is the format from before. **Existing files need the CMake option `-DWITH_SQLITE=ON`,** which is off by default. Without it, there is the new error `BTC_ERR_UNSUPPORTED_FORMAT`, and the file stays as it is.

A build directory remembers its options. In an existing one, networking and wallet stay enabled until you change it.
