use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=vendor/WinDivert-2.2.2-A/x64/WinDivert.dll");
    println!("cargo:rerun-if-changed=vendor/WinDivert-2.2.2-A/x64/WinDivert64.sys");
    println!("cargo:rerun-if-changed=winnetmanager.manifest");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let divert_dir = manifest_dir
        .join("vendor")
        .join("WinDivert-2.2.2-A")
        .join("x64");

    // Locate target/<profile> across both legacy (target/<profile>/build/<pkg>-<hash>/out)
    // and newer Cargo build-dir layouts (target/<profile>/build/<pkg>/<hash>/out).
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let target_profile_dir = out_dir
        .ancestors()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("build"))
        .and_then(|build_dir| build_dir.parent())
        .or_else(|| out_dir.ancestors().nth(3));
    if let Some(target_profile_dir) = target_profile_dir {
        for file in ["WinDivert.dll", "WinDivert64.sys"] {
            let src = divert_dir.join(file);
            let dst = target_profile_dir.join(file);
            if src.exists() {
                let _ = fs::copy(&src, &dst);
            }
        }
    }

    // Delay-load WinDivert.dll on Windows MSVC so default zero-driver mode never maps WinDivert.dll
    // into process memory and missing WinDivert.dll never crashes startup before main().
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=WinNetManager=/DELAYLOAD:WinDivert.dll");
        println!("cargo:rustc-link-lib=delayimp");
    }

    // Embed Windows UAC requireAdministrator + PerMonitorV2 DPI manifest into release WinNetManager.exe
    // (or when WINNET_EMBED_UAC=1). Skipping requireAdministrator on debug/test profiles allows
    // `cargo test` to execute unit test harnesses without requiring an elevated shell.
    let embed_uac = env::var("PROFILE").as_deref() == Ok("release")
        || env::var("WINNET_EMBED_UAC").is_ok();
    if embed_uac
        && env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let manifest_path = manifest_dir.join("winnetmanager.manifest");
        if manifest_path.exists() {
            println!("cargo:rustc-link-arg-bin=WinNetManager=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg-bin=WinNetManager=/MANIFESTUAC:NO");
            println!(
                "cargo:rustc-link-arg-bin=WinNetManager=/MANIFESTINPUT:{}",
                manifest_path.display()
            );
        }
    }
}
