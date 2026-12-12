# seedgen

A small standalone command-line tool that generates a BIP-39 seed phrase and
shows the first Ethereum private key derived from it, as text and as a QR code
drawn in the terminal.

## Usage

```
seedgen [--words 12|15|18|21|24] [--no-qr]
```

- `--words N` sets the length of the seed phrase (default 24).
- `--no-qr` skips the QR code.

Each run prints a new seed phrase, the derivation path, the address, the
private key in hex, and a QR code of the private key.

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
