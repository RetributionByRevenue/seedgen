//! seedgen: generate a BIP-39 seed phrase, derive the first Ethereum account
//! (m/44'/60'/0'/0/0), and print its private key as text and as a QR code.
//! Optionally save the phrase as, or load it from, an encrypted keystore file
//! in the format THORSwap and other THORChain wallets use.

mod keystore;

use bip32::{DerivationPath, XPrv};
use bip39::Mnemonic;
use qrcode::{Color, EcLevel, QrCode};
use sha3::{Digest, Keccak256};
use std::io::{IsTerminal, Write};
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
         Usage: seedgen [--words 12|15|18|21|24] [--keystore FILE] [--no-qr]\n\
         \x20      seedgen --open FILE [--no-qr]\n\n\
         \x20 --words N        length of the seed phrase (default 24)\n\
         \x20 --keystore FILE  also save the new phrase as a password-encrypted keystore\n\
         \x20                  file (the format THORSwap and other THORChain wallets import)\n\
         \x20 --open FILE      read the phrase from an existing keystore file instead of\n\
         \x20                  generating a new one\n\
         \x20 --no-qr          do not print the QR code\n\n\
         The keystore password is asked for on the terminal, or read from standard\n\
         input when that is not a terminal.\n\n\
         The private key is the account at {PATH} with an empty BIP-39 passphrase,\n\
         the same first account MetaMask, Rabby and Ledger Live show for the phrase."
    );
    exit(2)
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("seedgen: {msg}");
    exit(1)
}

/// Ask for the keystore password without echo; when stdin is not a terminal,
/// read it as one line from stdin instead.
fn read_password(confirm: bool) -> String {
    let password = if std::io::stdin().is_terminal() {
        let first = rpassword::prompt_password("Keystore password: ").unwrap_or_else(|e| fail(e));
        if confirm {
            let second = rpassword::prompt_password("Repeat password:   ").unwrap_or_else(|e| fail(e));
            if first != second {
                fail("the two passwords do not match");
            }
        }
        first
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap_or_else(|e| fail(e));
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    if password.is_empty() {
        fail("the keystore password must not be empty");
    }
    password
}

/// Create the file readable only by the owner, refusing to replace an existing one.
fn write_new_file(path: &str, contents: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents.as_bytes())
}

fn main() {
    let mut words = 24usize;
    let mut words_given = false;
    let mut show_qr = true;
    let mut save_to: Option<String> = None;
    let mut open_from: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--words" | "-w" => {
                words = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage());
                if ![12, 15, 18, 21, 24].contains(&words) {
                    usage();
                }
                words_given = true;
            }
            "--keystore" | "-k" => save_to = Some(args.next().unwrap_or_else(|| usage())),
            "--open" | "-o" => open_from = Some(args.next().unwrap_or_else(|| usage())),
            "--no-qr" => show_qr = false,
            _ => usage(),
        }
    }
    if open_from.is_some() && (save_to.is_some() || words_given) {
        usage();
    }

    let mnemonic = if let Some(path) = &open_from {
        let file = std::fs::read_to_string(path).unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")));
        let mut password = read_password(false);
        let mut phrase = keystore::decrypt(&file, &password).unwrap_or_else(|e| fail(e));
        password.zeroize();
        let mnemonic = Mnemonic::parse(phrase.trim())
            .unwrap_or_else(|e| fail(format!("the keystore does not hold a valid BIP-39 phrase: {e}")));
        phrase.zeroize();
        mnemonic
    } else {
        // 12 words = 128 bits of entropy, 24 words = 256 bits; straight from the OS.
        let mut entropy = [0u8; 32];
        let len = words / 3 * 4;
        if let Err(e) = getrandom::getrandom(&mut entropy[..len]) {
            fail(format!("could not read OS randomness: {e}"));
        }
        let mnemonic = Mnemonic::from_entropy(&entropy[..len]).expect("valid entropy length");
        entropy.zeroize();
        mnemonic
    };
    let words = mnemonic.word_count();

    // Save the keystore before showing anything, so a failed save shows no phrase
    // that the user might take for the saved one.
    if let Some(path) = &save_to {
        if std::path::Path::new(path).exists() {
            fail(format!("{path} already exists; refusing to overwrite it"));
        }
        let mut password = read_password(true);
        let mut phrase = mnemonic.to_string();
        let file = keystore::encrypt(&phrase, &password).unwrap_or_else(|e| fail(e));
        // Read it back before trusting it.
        if keystore::decrypt(&file, &password).ok().as_deref() != Some(phrase.as_str()) {
            fail("internal error: the keystore did not decrypt back to the phrase");
        }
        phrase.zeroize();
        password.zeroize();
        write_new_file(path, &file).unwrap_or_else(|e| fail(format!("cannot write {path}: {e}")));
    }

    let mut account = derive(&mnemonic, "").unwrap_or_else(|e| fail(e));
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
    if let Some(path) = &save_to {
        println!("Keystore file:   {path}");
    }

    if show_qr {
        println!("\nPrivate key QR (64 hex characters, no 0x prefix):\n");
        match render_qr(&key_hex) {
            Ok(qr) => print!("{qr}"),
            Err(e) => fail(e),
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
