#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests bitcoin-wallet, in the current directory. It doesn't need the internet, the node is written in Python"""

import os, re, select, shutil, signal, socket, sqlite3, stat, struct, sys, tempfile, threading, time
from subprocess import PIPE, Popen, run

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "net", "test")]
from tooltests import tool_command
from tooltests_net import double_sha256, regtest_chain, run_spv_peer

COIN = 100000000
PASSWORD = "correct horse ~!"
WITNESS_BLOCK = 0x40000002


def fail(message, output=""):
    print("ERROR: bitcoin-wallet: %s\n%s" % (message, output))
    sys.exit(1)


def wallet(directory, args, code=0, network=True, stdin=""):
    """returns the output and the messages"""
    result = run(tool_command("bitcoin-wallet") + (["--regtest"] if network else []) + args, cwd=directory, input=stdin.encode(), stdout=PIPE, stderr=PIPE, timeout=120)
    output, messages = result.stdout.decode(), result.stderr.decode()
    if result.returncode != code:
        fail("%s returned %d instead of %d" % (args, result.returncode, code), output + messages)
    if code and output:
        fail("%s: an error belongs to stderr" % args, output)
    return output, messages


def check(expected, received, what):
    if expected != received:
        fail(what, "expected: %s\nreceived: %s" % (expected, received))


def sync(directory, blocks, code=0):
    """sync with a node that has these blocks, returns the messages"""
    errors = []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(60)
        threading.Thread(target=run_spv_peer, args=(listener, blocks, errors, WITNESS_BLOCK), daemon=True).start()
        messages = wallet(directory, ["--ips", "127.0.0.1:%d" % listener.getsockname()[1], "sync"], code)[1]
    if errors:
        fail("wrong requests: %s" % errors, messages)
    return messages


def scanned(messages):
    """the numbers of the first message about the blocks, or None"""
    match = re.search(r"^Get (\d+) blocks", messages, re.M)
    return int(match.group(1)) if match else None


def script_of(address):
    """the script of a P2WPKH address, without a check of its checksum"""
    if not re.fullmatch("bcrt1q[a-z0-9]{38}", address):
        fail("not a P2WPKH address", address)
    number = 0
    for char in address[6:-6]:
        number = number * 32 + "qpzry9x8gf2tvdw0s3jn54khce6mua7l".index(char)
    return b"\x00\x14" + number.to_bytes(20, "big")


def transaction(inputs, outputs):
    """inputs: (txid, n), outputs: (amount, script)"""
    data = struct.pack("<iB", 2, len(inputs))
    for txid, n in inputs:
        data += txid + struct.pack("<IBI", n, 0, 0xffffffff)
    data += bytes([len(outputs)])
    for amount, script in outputs:
        data += struct.pack("<qB", amount, len(script)) + script
    return data + struct.pack("<I", 0)


def add_block(blocks, txs, coinbase_script=b"\x51"):
    """add a block with a coinbase transaction and up to one other one"""
    height = len(blocks)
    coinbase = struct.pack("<iB32sIB4sIBqB", 1, 1, b"", 0xffffffff, 4, struct.pack("<I", height), 0xffffffff, 1, 50 * COIN, len(coinbase_script)) + coinbase_script + struct.pack("<I", 0)
    txs = [coinbase] + txs
    root = double_sha256(b"".join(double_sha256(tx) for tx in txs)) if len(txs) == 2 else double_sha256(coinbase)
    timestamp = int(time.time()) - 300 + height
    for nonce in range(1000):
        header = struct.pack("<i32s32sIII", 4, blocks[-1][0], root, timestamp, 0x207fffff, nonce)
        if double_sha256(header)[31] < 0x7f:
            break
    blocks.append((double_sha256(header), header, txs))


def test_arguments(directory):
    # an option for another command isn't ignored
    for args in [], ["unknown"], ["getbalance", "1"], ["--unknown", "getbalance"], ["--wallet"], ["addressinfo"], ["addressinfo", "1", "2"], ["getnewaddress", "1"], \
            ["--details"], ["--details", "getbalance"], ["--details", "create"], ["--details", "sync"], ["--details", "addressinfo", "1"]:
        messages = wallet(directory, args, code=1)[1]
        if "Usage: bitcoin-wallet" not in messages:
            fail("no help for %s" % args, messages)
    check([], os.listdir(directory), "a file in spite of wrong arguments")
    if "Usage: bitcoin-wallet" not in wallet(directory, ["--help"])[0] or "libbtc 0." not in wallet(directory, ["-v"])[0]:
        fail("no help or version")
    for command in ["checkpassword"], ["sync"], ["getbalance"], ["getnewaddress"], ["listaddresses"], ["listunspent"], ["listtransactions"], ["addressinfo", "1"]:
        messages = wallet(directory, command, code=1)[1]
        if "Error: wallet-regtest.db: the file can't be read or written\nUse the command create" not in messages:
            fail("%s without a file" % command, messages)
    check([], os.listdir(directory), "no command except create makes a file")


def test_files(directory):
    wallet(directory, ["create"], stdin="\n")
    check(["wallet-regtest.db"], os.listdir(directory), "wrong files")
    if os.name == "posix":
        check(0o600, stat.S_IMODE(os.stat(os.path.join(directory, "wallet-regtest.db")).st_mode), "wrong permissions")
    # without a question for the password, so the missing one isn't the error
    if "already exists" not in wallet(directory, ["create"], code=1)[1]:
        fail("a wallet was overwritten")
    for args, start in (["--wallet", "main.db"], "bc1q"), (["--testnet", "-w", "test.db"], "tb1q"):
        wallet(directory, args + ["create"], network=False, stdin="\n")
        address = wallet(directory, args + ["getnewaddress"], network=False)[0]
        if not address.startswith(start):
            fail("wrong network", address)
        messages = wallet(directory, ["--wallet", args[-1], "getnewaddress"], code=1)[1]
        if "network" not in messages:
            fail("the wallet of another network was accepted", messages)
    # nothing listens on this port
    if "Error: no connection is left" not in wallet(directory, ["--ips", "127.0.0.1:1", "sync"], code=1)[1]:
        fail("no error without a node")
    with open(os.path.join(directory, "other.db"), "wb") as f:
        f.write(b"something else")
    if "this isn't a headers file" not in wallet(directory, ["--headers", "other.db", "sync"], code=1)[1]:
        fail("no error with a wrong headers file")


def test_sync(directory):
    output, messages = wallet(directory, ["create"], stdin="\n")
    check("", output, "create has a result")
    if "isn't encrypted" not in messages:
        fail("no warning about the key", messages)
    check(("0.00000000 BTC\n", "No block is known yet, use the command sync\n"), wallet(directory, ["getbalance"]), "wrong balance of a new wallet")
    first, second = [wallet(directory, ["getnewaddress"])[0].strip() for _ in range(2)]
    if first == second:
        fail("the same address twice", first)

    # the old blocks aren't downloaded
    old = regtest_chain(150, 0)
    messages = sync(directory, old)
    check(None, scanned(messages), "old blocks")
    blocks = list(old)
    payment = transaction([(b"\x11" * 32, 0)], [(7, b"\x51"), (123456789, script_of(first)), (1, script_of(second))])
    payment_id = double_sha256(payment)
    add_block(blocks, [payment])
    add_block(blocks, [], script_of(second))
    messages = sync(directory, blocks)
    check(2, scanned(messages), "the number of blocks")
    if "\nUp to block 152 (" not in messages:
        fail("wrong last block", messages)

    # the output can be read by a script, the rest goes to stderr
    output, messages = wallet(directory, ["getbalance"])
    check("51.23456790 BTC\n50.00000000 BTC of it are new coins from mining, which can't be spent yet\n", output, "wrong balance")
    if not re.fullmatch(r"Up to block 152 \(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\)\n", messages):
        fail("wrong last block", messages)
    check("%s  1.23456789 BTC\n%s  50.00000001 BTC\n" % (first, second), wallet(directory, ["listaddresses"])[0], "wrong addresses")
    check((info(second, 1, "50.00000001"), messages), wallet(directory, ["addressinfo", second]), "wrong info about a payment")
    mined_id = double_sha256(blocks[152][2][0])[::-1].hex()
    check(["2  1.23456789 BTC  %s  %s:1" % (first, payment_id[::-1].hex()), "2  0.00000001 BTC  %s  %s:2" % (second, payment_id[::-1].hex()),
           "1  50.00000000 BTC  %s  %s:0  (new coins, can't be spent yet)" % (second, mined_id)],
          wallet(directory, ["listunspent"])[0].splitlines(), "wrong outputs")

    # a spent output disappears from the balance, but not from the history. Only new blocks are downloaded
    spend = transaction([(payment_id, 1)], [(23456789, script_of(second)), (99990000, b"\x51")])
    add_block(blocks, [spend])
    check(1, scanned(sync(directory, blocks)), "the number of new blocks")
    check(None, scanned(sync(directory, blocks)), "downloaded again")
    check("50.23456790 BTC", wallet(directory, ["getbalance"])[0].splitlines()[0], "wrong balance after spending")
    lines = [line.split("  ") for line in wallet(directory, ["listtransactions"])[0].splitlines()]
    check([["3", "+1.23456790 BTC", payment_id[::-1].hex()], ["2", "+50.00000000 BTC", mined_id, "(new coins)"],
           ["1", "-1.00000000 BTC", double_sha256(spend)[::-1].hex()]], [line[1:] for line in lines], "wrong transactions")

    # a longer chain without the last two blocks. The payment is unspent again
    other = blocks[:152]
    for _ in range(4):
        add_block(other, [])
    messages = sync(directory, other)
    if "Reorganization: 2 blocks" not in messages:
        fail("no reorganization", messages)
    check(4, scanned(messages), "blocks after the reorganization")
    check("1.23456790 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance after the reorganization")

    # a transaction that isn't part of its block. The blocks before it stay
    wrong = list(other)
    for i in range(3):
        add_block(wrong, [transaction([(b"\x22" * 32, i)], [(5, script_of(first))])])
    block_hash, header, txs = wrong[157]
    wrong[157] = (block_hash, header, [txs[0], transaction([(b"\x22" * 32, 1)], [(6, script_of(first))])])
    messages = sync(directory, wrong, code=1)
    if "Error: no connection is left, and not all blocks are here" not in messages:
        fail("the wrong transaction was accepted", messages)
    check("1.23456795 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance after an error")
    wrong[157] = (block_hash, header, txs)
    check(2, scanned(sync(directory, wrong)), "it doesn't continue after the error")
    check("1.23456805 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance at the end")

    # a node that doesn't know the last blocks yet changes nothing
    headers_file = os.path.join(directory, "headers-regtest.db")
    os.remove(headers_file)
    messages = sync(directory, wrong[:-2])
    if scanned(messages) or "Reorganization" in messages or "\nUp to block 158 (" not in messages:
        fail("wrong result with a shorter chain", messages)

    # the headers can be downloaded again
    os.remove(headers_file)
    check(None, scanned(sync(directory, wrong)), "blocks again with new headers")
    third = wallet(directory, ["getnewaddress"])[0].strip()
    if third in (first, second):
        fail("an address was used again", third)

    # another program uses the wallet
    db = sqlite3.connect(os.path.join(directory, "wallet-regtest.db"), isolation_level=None)
    db.execute("BEGIN EXCLUSIVE")
    if "used by another program" not in wallet(directory, ["getbalance"], code=1)[1]:
        fail("no error for a locked file")
    db.close()


def info(address, index, received="0.00000000", account="m/84h/1h/0h"):
    """what addressinfo prints"""
    return "address:   %s\ntype:      P2WPKH\npath:      %s/0/%d\nreceived:  %s BTC\n" % (address, account, index, received)


def test_addresses(directory):
    """the type and the path of new and old addresses"""
    no_block = "No block is known yet, use the command sync\n"
    file = os.path.join(directory, "wallet-regtest.db")
    wallet(directory, ["create"], stdin="\n")
    first = wallet(directory, ["getnewaddress"])[0].strip()
    line, messages = wallet(directory, ["--details", "getnewaddress"])
    second = line.split()[0]
    check(("%s  P2WPKH  m/84h/1h/0h/0/1\n" % second, ""), (line, messages), "wrong details of a new address")
    check(("%s  0.00000000 BTC\n%s  0.00000000 BTC\n" % (first, second), no_block), wallet(directory, ["listaddresses"]), "the output has changed")
    check("%s  0.00000000 BTC  P2WPKH  m/84h/1h/0h/0/0\n%s  0.00000000 BTC  P2WPKH  m/84h/1h/0h/0/1\n" % (first, second),
          wallet(directory, ["listaddresses", "--details"])[0], "wrong details of the list")
    script_of(second) # it is an address

    # an old address. The option can be anywhere, and a QR code has capital letters
    check((info(first, 0), no_block), wallet(directory, ["addressinfo", first]), "wrong info")
    check(info(second, 1), wallet(directory, ["addressinfo", second.upper()])[0], "wrong info with capital letters")

    # Another copy of the file has given out more addresses. 2 + 100 are known
    shutil.copy(file, os.path.join(directory, "newer.db"))
    db = sqlite3.connect(os.path.join(directory, "newer.db"))
    db.execute("UPDATE meta SET value = 101 WHERE key = 'next_index'")
    db.commit()
    db.close()
    last, unknown = [wallet(directory, ["-w", "newer.db", "getnewaddress"])[0].strip() for _ in range(2)]
    warning = "Warning: wallet-regtest.db hasn't given out this address yet. It could be an old backup, then getnewaddress returns used addresses again\n"
    check((info(last, 101), no_block + warning), wallet(directory, ["addressinfo", last]), "wrong info about the last address")
    check("Error: %s isn't one of the first 102 addresses of wallet-regtest.db\n" % unknown, wallet(directory, ["addressinfo", unknown], code=1)[1], "wrong error for an unknown address")
    check((info(unknown, 102), no_block), wallet(directory, ["-w", "newer.db", "addressinfo", unknown]), "wrong info about the unknown address")

    wrong = first[:-1] + ("q" if first[-1] != "q" else "p")
    for address, error in (wrong, "invalid address"), ("", "invalid address"), ("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "this belongs to another network"):
        check("Error: %s: %s\n" % (address, error), wallet(directory, ["addressinfo", address], code=1)[1], "wrong error for %r" % address)

    # the path of the main network is different, and the short options still work
    wallet(directory, ["-w", "main.db", "create"], network=False, stdin="\n")
    address, _, path = wallet(directory, ["-d", "-w", "main.db", "getnewaddress", "--details"], network=False)[0].split()
    check("m/84h/0h/0h/0/0", path, "wrong path on the main network")
    check(info(address, 0, account="m/84h/0h/0h"), wallet(directory, ["-w", "main.db", "addressinfo", address], network=False)[0], "wrong info on the main network")


def test_password(directory):
    """the password is the first line of stdin"""
    file = os.path.join(directory, "wallet-regtest.db")
    invalid = "a password can only have printable ASCII characters"
    # without a line, there is no wallet. Otherwise, a script with a mistake would create one without a password
    for stdin, error in ("", "there is no password in the input"), ("x" * 513 + "\n", "the password is too long"), \
            ("p\u00e4ssword\n", invalid), ("pass\0word\n", invalid), ("pass\tword\n", invalid), ("\x7f\n", invalid):
        check(("", "Error: %s\n" % error), wallet(directory, ["create"], code=1, stdin=stdin), "wrong error for %r" % stdin)
    check([], os.listdir(directory), "a file without a password")

    wallet(directory, ["create"], stdin="\n" + PASSWORD)
    messages = wallet(directory, ["checkpassword"], code=1, stdin="\n")[1]
    check("Error: wallet-regtest.db has no password, the key in it isn't encrypted. If you have set one, somebody has changed the file, so don't use its addresses\n", messages, "checkpassword without a password")
    os.remove(file)

    output, messages = wallet(directory, ["create"], stdin=PASSWORD + "\nsecond line\n")
    check("", output, "create has a result")
    check("Created wallet-regtest.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.\n", messages, "wrong message")
    with open(file, "rb") as f:
        if b"tprv" in f.read():
            fail("the key isn't encrypted")
    # the end of the line can be missing, or come from Windows
    for end in "\n", "", "\r\n":
        check(("The password is correct\n", ""), wallet(directory, ["checkpassword"], stdin=PASSWORD + end), "the password is wrong with the end %r" % end)
    for stdin, error in (PASSWORD + " \n", "wallet-regtest.db: wrong password"), ("\n", "wallet-regtest.db: wrong password"), ("", "there is no password in the input"):
        check("Error: %s\n" % error, wallet(directory, ["checkpassword"], code=1, stdin=stdin)[1], "wrong error for %r" % stdin)
    # everything else works without it
    wallet(directory, ["getnewaddress"])
    check(None, scanned(sync(directory, regtest_chain(5, 0))), "old blocks")
    check("0.00000000 BTC\n", wallet(directory, ["getbalance"])[0], "wrong balance")

    # somebody replaces the public key, to get the payments. It is the one of m/84h/1h/0h of another wallet
    os.rename(file, os.path.join(directory, "changed.db"))
    wallet(directory, ["create"], stdin="\n")
    account = "SELECT value FROM meta WHERE key = 'account'"
    db = sqlite3.connect(os.path.join(directory, "changed.db"))
    db.execute("ATTACH ? AS other", (file,))
    db.execute("UPDATE main.meta SET value = (%s) WHERE key = 'account'" % account.replace("meta", "other.meta"))
    db.commit()
    db.close()
    messages = wallet(directory, ["--wallet", "changed.db", "checkpassword"], code=1, stdin=PASSWORD + "\n")[1]
    check("Error: the addresses of changed.db don't belong to its key. Don't use them, the file was changed\n", messages, "the changed file was accepted")

    # as long as possible
    os.remove(file)
    wallet(directory, ["create"], stdin="x" * 512 + "\n")
    wallet(directory, ["checkpassword"], code=1, stdin="x" * 511 + "\n")
    wallet(directory, ["checkpassword"], stdin="x" * 512 + "\n")


def terminal(directory, command, dialog, code=0, kill=None):
    """Run a command in a terminal. dialog: (text to wait for, answer). Returns what somebody sees there"""
    import fcntl, pty, termios
    main, side = pty.openpty()

    def has_echo(): # macOS closes the other side when the program ends
        return bool(termios.tcgetattr(main)[3] & termios.ECHO)

    def set_terminal(): # Ctrl-C only works in the terminal of the session
        os.setsid()
        fcntl.ioctl(side, termios.TIOCSCTTY, 0)

    if not has_echo():
        fail("the test needs a terminal with echo")
    process = Popen(tool_command("bitcoin-wallet") + ["--regtest", command], cwd=directory, stdin=side, stdout=side, stderr=side, preexec_fn=set_terminal)
    seen, position = "", 0
    end = time.time() + 120 # valgrind is slow
    while True:
        finished = process.poll() is not None
        while select.select([main], [], [], 0 if finished else 0.02)[0]:
            data = os.read(main, 1000)
            seen += data.decode()
            if not data:
                break
        if finished:
            break
        if time.time() > end:
            process.kill()
            fail("%s doesn't end in a terminal" % command, seen)
        if dialog and dialog[0][0] in seen[position:]:
            if has_echo():
                fail("the password would be visible", seen)
            position = len(seen)
            os.write(main, dialog.pop(0)[1].encode())
            if kill and not dialog:
                process.send_signal(kill)
    echo = has_echo()
    os.close(main)
    os.close(side)
    if process.returncode != code or dialog:
        fail("%s in a terminal returned %d instead of %d" % (command, process.returncode, code), seen)
    if not echo:
        fail("the terminal stays without echo", seen)
    if PASSWORD in seen:
        fail("the password is visible", seen)
    return seen.replace("\r\n", "\n")


def test_terminal(directory):
    """somebody types the password"""
    first, second = "Password (press return for a wallet without encryption): ", "Repeat the password: "
    file = os.path.join(directory, "wallet-regtest.db")
    # nothing is created after an error. \3 is Ctrl-C, \4 is Ctrl-D
    seen = terminal(directory, "create", [(first, PASSWORD + "\n"), (second, PASSWORD + "x\n")], 1)
    check(first + "\n" + second + "\nError: the two passwords are different\n", seen, "wrong dialog")
    check(first + "\nError: there is no password in the input\n", terminal(directory, "create", [(first, "\4")], 1), "wrong dialog after Ctrl-D")
    terminal(directory, "create", [(first, "p\u00e4ssword\n")], 1)
    terminal(directory, "create", [(first, "abc\3")], -signal.SIGINT)
    terminal(directory, "create", [(first, PASSWORD + "\n"), (second, "\3")], -signal.SIGINT)
    for number in signal.SIGTERM, signal.SIGHUP:
        terminal(directory, "create", [(first, "abc")], -number, kill=number)
    check([], os.listdir(directory), "a file after an error")

    # an empty password isn't repeated
    seen = terminal(directory, "create", [(first, "\n")])
    check(first + "\nCreated wallet-regtest.db. The key in it isn't encrypted, so don't let anybody read this file.\n", seen, "wrong dialog without a password")
    if "Password" in terminal(directory, "create", [], 1):
        fail("a question for the password, but the file exists")
    os.remove(file)

    # Ctrl-Z (\32) does nothing
    seen = terminal(directory, "create", [(first, PASSWORD[:3] + "\32" + PASSWORD[3:] + "\n"), (second, PASSWORD + "\n")])
    check(first + "\n" + second + "\nCreated wallet-regtest.db. Nobody can restore a lost password, so test it sometimes with the command checkpassword.\n", seen, "wrong dialog")
    check("Password: \nThe password is correct\n", terminal(directory, "checkpassword", [("Password: ", PASSWORD + "\n")]), "wrong dialog of checkpassword")
    check("Password: \nError: wallet-regtest.db: wrong password\n", terminal(directory, "checkpassword", [("Password: ", PASSWORD + "x\n")], 1), "wrong dialog of checkpassword")
    check(("The password is correct\n", ""), wallet(directory, ["checkpassword"], stdin=PASSWORD + "\n"), "another password in a script")


def main():
    for test in test_arguments, test_files, test_addresses, test_password, test_terminal, test_sync:
        with tempfile.TemporaryDirectory() as directory:
            test(directory)


if __name__ == "__main__":
    main()
