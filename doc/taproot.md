# Taproot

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

## Scripts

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
