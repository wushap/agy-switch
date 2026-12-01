use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let assets_dir = workspace_root.join("assets");

    let x86_64_helper = assets_dir.join("agy-switch-helper-linux-x86_64");
    let aarch64_helper = assets_dir.join("agy-switch-helper-linux-aarch64");

    println!("cargo:rerun-if-changed={}", x86_64_helper.display());
    println!("cargo:rerun-if-changed={}", aarch64_helper.display());
    println!("cargo:rustc-check-cfg=cfg(has_embedded_wsl_helper_x86_64)");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_wsl_helper_aarch64)");

    if x86_64_helper.is_file() {
        println!("cargo:rustc-cfg=has_embedded_wsl_helper_x86_64");
        println!(
            "cargo:rustc-env=AGY_EMBEDDED_WSL_HELPER_X86_64={}",
            x86_64_helper.display()
        );
    }

    if aarch64_helper.is_file() {
        println!("cargo:rustc-cfg=has_embedded_wsl_helper_aarch64");
        println!(
            "cargo:rustc-env=AGY_EMBEDDED_WSL_HELPER_AARCH64={}",
            aarch64_helper.display()
        );
    }
}
