use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn locate_repo_root(manifest_dir: &Path) -> Option<PathBuf> {
    // Support packaged/vendored layout (`<crate>/zig/src/c_api.zig`) first,
    // then in-repository layout (`<repo>/src/c_api.zig`).
    let vendored = manifest_dir.join("zig");
    if vendored.join("src/c_api.zig").is_file() {
        return Some(vendored);
    }

    let repo_root = manifest_dir.parent().and_then(Path::parent)?;
    if repo_root.join("src/c_api.zig").is_file() {
        return Some(repo_root.to_path_buf());
    }

    None
}

fn zig_target_triple() -> String {
    let target = env::var("TARGET").expect("TARGET not set by Cargo");
    let arch_cfg = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os_cfg = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env_cfg = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let abi_cfg = env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default();

    let zig_arch = match arch_cfg.as_str() {
        "arm" if target.starts_with("thumb") => "thumb",
        other => other,
    };

    let macos_os;
    let zig_os = match os_cfg.as_str() {
        "macos" => {
            if let Ok(min_ver) = env::var("MACOSX_DEPLOYMENT_TARGET") {
                let trimmed = min_ver.trim();
                if !trimmed.is_empty() {
                    macos_os = format!("macos.{trimmed}");
                    macos_os.as_str()
                } else {
                    "macos"
                }
            } else {
                "macos"
            }
        }
        "none" | "unknown" => "freestanding",
        other => other,
    };

    let zig_abi = match os_cfg.as_str() {
        "macos" | "ios" | "tvos" | "watchos" | "visionos" | "freebsd" | "netbsd" | "openbsd" => {
            "none"
        }
        "none" | "unknown" => {
            if target.ends_with("eabihf") || abi_cfg == "eabihf" {
                "eabihf"
            } else if target.ends_with("eabi") || abi_cfg == "eabi" {
                "eabi"
            } else {
                "none"
            }
        }
        "windows" => {
            if env_cfg == "gnu" {
                "gnu"
            } else {
                "msvc"
            }
        }
        "linux" => {
            if !env_cfg.is_empty() {
                if abi_cfg == "eabihf" && !env_cfg.ends_with("eabihf") {
                    if env_cfg == "musl" {
                        "musleabihf"
                    } else {
                        "gnueabihf"
                    }
                } else {
                    env_cfg.as_str()
                }
            } else {
                "gnu"
            }
        }
        "android" => {
            if target.ends_with("androideabi") {
                "androideabi"
            } else {
                "android"
            }
        }
        "wasi" => "musl",
        _ => {
            if env_cfg.is_empty() {
                "none"
            } else {
                env_cfg.as_str()
            }
        }
    };

    format!("{zig_arch}-{zig_os}-{zig_abi}")
}

fn main() {
    println!("cargo:rerun-if-env-changed=DECAF448_LIB_DIR");
    println!("cargo:rerun-if-env-changed=ZIG");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let zig_root = locate_repo_root(&manifest_dir);
    if let Some(ref root) = zig_root {
        let include_dir = root.join("include");
        if include_dir.is_dir() {
            println!("cargo:include={}", include_dir.display());
        }
    }

    // Allow linking against a prebuilt static library when DECAF448_LIB_DIR is provided.
    if let Ok(lib_dir) = env::var("DECAF448_LIB_DIR") {
        let trimmed = lib_dir.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-link-search=native={trimmed}");
            println!("cargo:rustc-link-lib=static=decaf448");
            return;
        }
    }

    let zig_root = zig_root.unwrap_or_else(|| {
        panic!(
            "unable to locate src/c_api.zig relative to {}",
            manifest_dir.display()
        )
    });

    for rel in [
        "src/c_api.zig",
        "src/root.zig",
        "src/keys.zig",
        "src/decaf448.zig",
        "src/scalar.zig",
        "src/field.zig",
        "include/decaf448.h",
    ] {
        let path = zig_root.join(rel);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let zig_cache = out_dir.join("zig-cache");
    let zig_global_cache = out_dir.join("zig-global-cache");

    let os_cfg = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env_cfg = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let lib_filename = if os_cfg == "windows" && env_cfg == "msvc" {
        "decaf448.lib"
    } else {
        "libdecaf448.a"
    };
    let lib_path = out_dir.join(lib_filename);

    let opt_level = env::var("OPT_LEVEL").unwrap_or_else(|_| "2".to_owned());
    let zig_opt = match opt_level.as_str() {
        "0" => "safe",
        "s" | "z" => "small",
        _ => "fast",
    };

    let zig_bin = env::var("ZIG").unwrap_or_else(|_| "zig".to_owned());
    let zig_target = zig_target_triple();
    let c_api_src = zig_root.join("src/c_api.zig");

    let mut cmd = Command::new(&zig_bin);
    cmd.arg("build-lib")
        .arg("-target")
        .arg(&zig_target)
        .arg("-O")
        .arg(zig_opt)
        .arg("--cache-dir")
        .arg(&zig_cache)
        .arg("--global-cache-dir")
        .arg(&zig_global_cache)
        .arg(format!("-femit-bin={}", lib_path.display()));

    if os_cfg != "windows" && os_cfg != "none" && os_cfg != "unknown" {
        cmd.arg("-fPIC");
    }

    cmd.arg(&c_api_src);

    let output = cmd.output().unwrap_or_else(|err| {
        panic!(
            "failed to invoke Zig compiler `{zig_bin}` (set ZIG or DECAF448_LIB_DIR): {err}"
        )
    });

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "zig build-lib failed for target `{zig_target}` (status: {}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=decaf448");
}
