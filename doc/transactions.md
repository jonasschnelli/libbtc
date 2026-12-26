# Transactions

## Creating a transaction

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

## Signing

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
