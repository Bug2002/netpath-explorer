use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=NPCAP_SDK");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let sdk_root = env::var("NPCAP_SDK").unwrap_or_else(|_| r"C:\Users\Lab\npcap-sdk".to_string());
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let lib_subpath = match target_arch.as_str() {
        "x86_64" => PathBuf::from("Lib").join("x64"),
        "aarch64" => PathBuf::from("Lib").join("ARM64"),
        _ => PathBuf::from("Lib"),
    };

    let lib_dir = PathBuf::from(&sdk_root).join(lib_subpath);
    println!("cargo:rustc-link-search=native={}", lib_dir.display());

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        // Delay-load wpcap.dll so the worker can call SetDllDirectoryW("C:\\Windows\\System32\\Npcap")
        // and return an explicit error if Npcap is absent instead of failing at process startup.
        println!("cargo:rustc-link-arg=/DELAYLOAD:wpcap.dll");
        println!("cargo:rustc-link-lib=delayimp");
    }
}
