use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("expected bench/compare inside repository root")
        .to_path_buf();

    println!("cargo:rerun-if-changed={}", repo_root.join("src").display());
    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("include/decaf448.h").display()
    );
    println!("cargo:rerun-if-env-changed=DECAF448_ZIG_LIB_DIR");
    println!("cargo:rerun-if-env-changed=DECAF448_GIG_LIB_DIR");
    println!("cargo:rerun-if-env-changed=LIBDECAF_LIB_DIR");

    let zig_lib_dir = if let Ok(dir) = env::var("DECAF448_ZIG_LIB_DIR") {
        PathBuf::from(dir)
    } else {
        let default_lib = repo_root.join("zig-out/lib/libdecaf448.a");
        if !default_lib.exists() {
            let status = Command::new("zig")
                .args(["build", "-Doptimize=ReleaseFast"])
                .current_dir(&repo_root)
                .status()
                .expect("failed to invoke `zig build -Doptimize=ReleaseFast`");
            assert!(status.success(), "`zig build -Doptimize=ReleaseFast` failed");
        }
        repo_root.join("zig-out/lib")
    };

    println!("cargo:rustc-link-search=native={}", zig_lib_dir.display());
    println!("cargo:rustc-link-lib=static=decaf448");

    if env::var_os("CARGO_FEATURE_WITH_GIG").is_some() {
        let gig_dir = env::var("DECAF448_GIG_LIB_DIR")
            .expect("DECAF448_GIG_LIB_DIR must be set when `with_gig` feature is enabled");
        println!("cargo:rustc-link-search=native={gig_dir}");
        println!("cargo:rustc-link-lib=static=decaf448_gig");
    }

    if env::var_os("CARGO_FEATURE_WITH_LIBDECAF").is_some() {
        let ldec_dir = env::var("LIBDECAF_LIB_DIR")
            .expect("LIBDECAF_LIB_DIR must be set when `with_libdecaf` feature is enabled");
        println!("cargo:rustc-link-search=native={ldec_dir}");
        println!("cargo:rustc-link-lib=static=decaf_c");
    }
}
