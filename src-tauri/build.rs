use std::env;
use std::fs;
use std::path::PathBuf;

#[path = "src/client_keys.rs"]
mod client_keys;
#[path = "src/dpapi.rs"]
mod dpapi;

use client_keys::Source;

const ID: &str = "EAGLE_GOOGLE_CLIENT_ID";
const SECRET: &str = "EAGLE_GOOGLE_CLIENT_SECRET";

fn add_google_keys() {
    for name in [ID, SECRET] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let path = client_keys::location(&PathBuf::from(env::var_os("USERPROFILE").unwrap_or_default()));
    println!("cargo:rerun-if-changed={}", path.display());
    let from_environment = env::var(ID).ok().zip(env::var(SECRET).ok());
    let stored = fs::read_to_string(&path).ok();
    match client_keys::choose(from_environment, stored, |sealed| dpapi::run_crypt(sealed, false)) {
        Ok((source, (id, secret))) => {
            let from = match source {
                Source::Environment => "the terminal's environment variables".to_string(),
                Source::File => path.display().to_string(),
            };
            println!("cargo:warning=Google sign-in keys taken from {from}");
            println!("cargo:rustc-env={ID}={id}");
            println!("cargo:rustc-env={SECRET}={secret}");
        }
        Err(reason) => {
            let message = format!("Google sign-in keys: {reason}. Save them with scripts\\protect-google-client.ps1");
            if client_keys::required(&env::var("PROFILE").unwrap_or_default()) {
                panic!("{message}");
            }
            println!("cargo:warning={message}");
        }
    }
}

fn main() {
    add_google_keys();
    tauri_build::build()
}
