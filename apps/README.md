# Apps

**There is no app yet.** This directory is the place for complete programs that connect several parts of libbtc. The first one is going to be an SPV client with a wallet, `apps/spv-wallet/`. It has to wait until the wallet is rewritten.

An app is a project of its own that happens to be in this repository:

* It only uses the public headers of the libraries, nothing from `src/`.
* It is off by default (`WITH_APPS`), and it can also be built outside of this repository, with an installed libbtc.
* It connects the network client with the wallet, because these two don't know each other. What every client needs belongs into one of the libraries.
* If it becomes a product with its own users and releases, it moves to its own repository.

Small programs for a single task aren't apps. They are in `tools/` and `net/tools/`, next to the library that they use. [doc/architecture.md](../doc/architecture.md#directories) explains the difference.
