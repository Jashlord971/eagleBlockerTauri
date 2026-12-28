use std::env;
use std::fs;
use std::path::PathBuf;

#[path = "src/client_keys.rs"]
mod client_keys;

const ID: &str = "EAGLE_GOOGLE_CLIENT_ID";
const SECRET: &str = "EAGLE_GOOGLE_CLIENT_SECRET";
const FILE: &str = "EAGLE_GOOGLE_CLIENT_FILE";

fn client_file() -> Option<PathBuf> {
    if let Some(path) = env::var_os(FILE) {
        return Some(PathBuf::from(path));
    }
    let downloads = PathBuf::from(env::var_os("USERPROFILE")?).join("Downloads");
    let found = fs::read_dir(&downloads)
        .ok()?
        .flatten()
        .find(|entry| entry.file_name().to_str().is_some_and(client_keys::is_client_file))
        .map(|entry| entry.path());
    if found.is_none() {
        println!("cargo:rerun-if-changed={}", downloads.display());
    }
    found
}

fn add_google_keys() {
    for name in [ID, SECRET, FILE] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    if env::var_os(ID).is_some() && env::var_os(SECRET).is_some() {
        return;
    }
    let keys = client_file().and_then(|path| {
        println!("cargo:rerun-if-changed={}", path.display());
        client_keys::keys_in(&fs::read_to_string(path).ok()?)
    });
    match keys {
        Some((id, secret)) => {
            println!("cargo:rustc-env={ID}={id}");
            println!("cargo:rustc-env={SECRET}={secret}");
        }
        None => println!("cargo:warning=Google sign-in is left out: no OAuth client file was found"),
    }
}

fn main() {
    add_google_keys();
    tauri_build::build()
}
