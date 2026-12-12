//! seedgen: generate a BIP-39 seed phrase, derive the first Ethereum account
//! (m/44'/60'/0'/0/0), and print its private key as text and as a QR code.

use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use qrcode::{Color, EcLevel, QrCode};
use sha3::{Digest, Keccak256};
use std::process::exit;
use zeroize::Zeroize;

const PATH: &str = "m/44'/60'/0'/0/0";

struct Account {
    private_key: [u8; 32],
    address: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// EIP-55 mixed-case checksum address from a 20-byte address.
fn checksum_address(addr: &[u8]) -> String {
    let lower = hex(addr);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        out.push(if nibble >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

fn derive(mnemonic: &Mnemonic, passphrase: &str) -> Result<Account, String> {
    let mut seed = mnemonic.to_seed(passphrase);
    let path: DerivationPath = PATH.parse().map_err(|e| format!("bad path: {e}"))?;
    let xprv = XPrv::derive_from_path(seed, &path).map_err(|e| format!("derivation: {e}"))?;
    seed.zeroize();

    let private_key: [u8; 32] = xprv.private_key().to_bytes().into();
    let public = xprv.public_key().public_key().to_encoded_point(false);
    let hash = Keccak256::digest(&public.as_bytes()[1..]);
    Ok(Account {
        private_key,
        address: checksum_address(&hash[12..]),
    })
}

/// Render a QR code with half-block characters and explicit black-on-white
/// colours, so it scans the same on dark and light terminals.
fn render_qr(data: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| format!("qr: {e}"))?;
    let width = code.width() as i32;
    let colors = code.to_colors();
    const QUIET: i32 = 4;
    let dark = |x: i32, y: i32| {
        x >= 0
            && y >= 0
            && x < width
            && y < width
            && colors[(y * width + x) as usize] == Color::Dark
    };
    let mut out = String::new();
    let mut y = -QUIET;
    while y < width + QUIET {
        out.push_str("  ");
        for x in -QUIET..width + QUIET {
            // Upper half block: foreground paints the top module, background the bottom.
            let fg = if dark(x, y) { 16 } else { 231 };
            let bg = if dark(x, y + 1) { 16 } else { 231 };
            out.push_str(&format!("\x1b[38;5;{fg};48;5;{bg}m\u{2580}"));
        }
        out.push_str("\x1b[0m\n");
        y += 2;
    }
    Ok(out)
}

fn usage() -> ! {
    eprintln!(
        "seedgen - generate a BIP-39 seed phrase and its first Ethereum private key\n\n\
         Usage: seedgen [--words 12|15|18|21|24] [--no-qr]\n\n\
         \x20 --words N   length of the seed phrase (default 24)\n\
         \x20 --no-qr     do not print the QR code\n\n\
         The private key is the account at {PATH} with an empty BIP-39 passphrase,\n\
         the same first account MetaMask, Rabby and Ledger Live show for the phrase."
    );
    exit(2)
}

fn main() {
    let mut words = 24usize;
    let mut show_qr = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--words" | "-w" => {
                words = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage());
                if ![12, 15, 18, 21, 24].contains(&words) {
                    usage();
                }
            }
            "--no-qr" => show_qr = false,
            _ => usage(),
        }
    }

    // 12 words = 128 bits of entropy, 24 words = 256 bits; straight from the OS.
    let mut entropy = [0u8; 32];
    let len = words / 3 * 4;
    if let Err(e) = getrandom::getrandom(&mut entropy[..len]) {
        eprintln!("could not read OS randomness: {e}");
        exit(1);
    }
    let mnemonic = Mnemonic::from_entropy(&entropy[..len]).expect("valid entropy length");
    entropy.zeroize();

    let mut account = match derive(&mnemonic, "") {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            exit(1);
        }
    };
    let mut key_hex = hex(&account.private_key);
    account.private_key.zeroize();

    println!("Seed phrase ({words} words):\n");
    let list: Vec<&str> = mnemonic.words().collect();
    for (i, row) in list.chunks(4).enumerate() {
        let line: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(j, w)| format!("{:>2}. {:<10}", i * 4 + j + 1, w))
            .collect();
        println!("  {}", line.join(" ").trim_end());
    }
    println!("\nDerivation path: {PATH}");
    println!("Address:         {}", account.address);
    println!("Private key:     0x{key_hex}");

    if show_qr {
        println!("\nPrivate key QR (64 hex characters, no 0x prefix):\n");
        match render_qr(&key_hex) {
            Ok(qr) => print!("{qr}"),
            Err(e) => {
                eprintln!("{e}");
                exit(1);
            }
        }
    }
    key_hex.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    // The well-known Hardhat/Anvil development phrase and its first account.
    #[test]
    fn hardhat_vector() {
        let m = Mnemonic::parse("test test test test test test test test test test test junk").unwrap();
        let a = derive(&m, "").unwrap();
        assert_eq!(
            hex(&a.private_key),
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        );
        assert_eq!(a.address, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    }

    #[test]
    fn word_counts() {
        for (bytes, words) in [(16, 12), (20, 15), (24, 18), (28, 21), (32, 24)] {
            let m = Mnemonic::from_entropy(&vec![7u8; bytes]).unwrap();
            assert_eq!(m.words().count(), words);
        }
    }
}
