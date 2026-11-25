use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=vendor/WinDivert-2.2.2-A/x64/WinDivert.dll");
    println!("cargo:rerun-if-changed=vendor/WinDivert-2.2.2-A/x64/WinDivert64.sys");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let divert_dir = manifest_dir
        .join("vendor")
        .join("WinDivert-2.2.2-A")
        .join("x64");

    // OUT_DIR is typically target/<profile>/build/<pkg>-<hash>/out
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    if let Some(target_profile_dir) = out_dir.ancestors().nth(3) {
        for file in ["WinDivert.dll", "WinDivert64.sys"] {
            let src = divert_dir.join(file);
            let dst = target_profile_dir.join(file);
            if src.exists() {
                let _ = fs::copy(&src, &dst);
            }
        }
    }
}
