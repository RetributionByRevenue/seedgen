# seedgen

A small standalone command-line tool that generates a BIP-39 seed phrase and
shows the first Ethereum private key derived from it, as text and as a QR code
drawn in the terminal.

## Usage

```
seedgen [--words 12|15|18|21|24] [--keystore FILE] [--no-qr]
seedgen --open FILE [--no-qr]
```

- `--words N` sets the length of the seed phrase (default 24).
- `--keystore FILE` also saves the new phrase as a password-encrypted keystore
  file.
- `--open FILE` reads the phrase from an existing keystore file instead of
  generating a new one.
- `--no-qr` skips the QR code.

Each run prints a new seed phrase, the derivation path, the address, the
private key in hex, and a QR code of the private key.

## Keystore files

The keystore is the `xchain-keystore` format that THORSwap (SwapKit), Asgardex
and other THORChain wallets export and import: a JSON file holding the seed
phrase encrypted with AES-128-CTR, under a key stretched from your password
with PBKDF2-HMAC-SHA256 (262,144 rounds), with a BLAKE2b-256 check value.

The password is asked for on the terminal without echo. When standard input is
not a terminal, it is read as one line from standard input instead. The file is
created readable only by you, and an existing file is never overwritten.

The keystore holds the whole seed phrase, so a wallet that imports it derives
all of its chains from it, not only the Ethereum account shown here.

## Details

- Entropy comes from the operating system's random source.
- The private key is the account at `m/44'/60'/0'/0/0` with an empty BIP-39
  passphrase, the first account MetaMask, Rabby and Ledger Live derive from the
  same phrase.
- The QR code holds the 64 hex characters of the key with no `0x` prefix. It is
  drawn black on white with half-block characters, so it scans on dark and
  light terminals.

## Security

The seed phrase and private key are printed to the terminal in plain text.
They stay in the terminal's scrollback, and in a file if you redirect the
output. Run it on a machine you trust, ideally offline, and clear the
scrollback afterwards.

## Build

```
cargo build --release
```

The build is configured for a statically linked `x86_64-unknown-linux-gnu`
binary, written to `target/x86_64-unknown-linux-gnu/release/seedgen`.

```
cargo test
```

checks the derivation against the well-known Hardhat development phrase.
