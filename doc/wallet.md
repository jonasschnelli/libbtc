# The wallet

`libbtc_wallet` receives bitcoins and stores them in a file. **It is experimental, so don't use it for real funds. It can't spend anything yet, and it stores the master key in plain text.**

It has one master key and only one type of address, P2WPKH (`bc1q...`). An application gives it complete blocks, and the wallet keeps the transactions that belong to its keys. It has no networking of its own. [wallet.h](../wallet/include/btc/wallet.h) describes every function.

## Keys and addresses

* `btc_wallet_create` makes a random master key and remembers the time. No block from before that time (minus two hours, because the time in a block can be wrong) can contain a payment to it, so none of them has to be downloaded.
* The addresses have the path `m/84h/0h/0h/0/i` of BIP84, on test networks `m/84h/1h/0h/0/i`. Every other wallet with BIP84 finds the same ones with the same master key.
* `btc_wallet_get_new_address` returns the next address. The new index is on the disk before the application gets the address, so no address is given out twice, even after a power failure.
* The wallet also watches the next 100 keys (`BTC_WALLET_LOOKUP_WINDOW`). It finds payments to addresses that an old backup of the file doesn't know yet, and then doesn't give them out again. These keys are derived when the file is opened, and not stored.

## Blocks

`btc_wallet_add_block` expects the blocks in the right order, without gaps. The wallet compares the hash of the previous block, but it doesn't check the proof of work or the merkle root. The network client does that.

* Of a block with a payment, the wallet stores the complete transactions that belong to it, and forgets the others.
* A spent output isn't deleted. It gets the ID of the transaction that has spent it, so the history stays complete.
* New coins from mining can't be spent for 100 blocks. The balance shows them separately.
* The hashes of the last 1,000 blocks are stored. After a reorganization, `btc_wallet_follow_chain` finds the last common block and undoes everything after it: the transactions disappear, and what they had spent is unspent again. If none of the 1,000 blocks is part of the chain any more, the wallet starts from the beginning.
* Unconfirmed transactions aren't stored.

## The file

It is a [SQLite](https://sqlite.org) database, so its content can be seen with the program `sqlite3`:

| Table | Content |
|---|---|
| `meta` | The genesis block of the network, the time of the creation, the index of the next address |
| `secrets` | The master key (`xprv...`). Triggers refuse to change or delete it |
| `blocks` | Height, hash and time of the last blocks |
| `txs` | The transactions of the wallet, with their block |
| `outputs` | The outputs that belong to the wallet, and what has spent them |

Only the master key is irreplaceable. The rest can be found again in the blocks.

* **Who can read it:** only the user who has created it (mode 0600). Windows uses the permissions of the directory. **The key isn't encrypted**, so a copy of the file, for example in a backup, is enough to spend the coins.
* **Crashes:** a block is stored completely or not at all. The wallet waits until the data is really on the disk (`synchronous=EXTRA`, `fullfsync`). Blocks without a transaction for the wallet are written together every few seconds. After a crash, they are downloaded again.
* **One program at a time:** the file is locked while it is open.
* **When it is opened,** the whole file is checked for damage. A file of another network, or of a newer version of libbtc, is refused.
* **Backup:** close the wallet, then copy the file. A `wallet.db-journal` next to it belongs to a crash. Don't delete it, the wallet needs it to repair the file.

## How it was checked

The unit tests compare the wallet with a simple second implementation, after each of 250 random steps: blocks with payments, reorganizations, and closing and opening the file. They also open damaged files and copies from the middle of a transaction. Of 18 deliberate mistakes in a copy of the code, the tests found all.
