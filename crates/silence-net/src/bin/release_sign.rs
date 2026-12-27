use std::collections::BTreeMap;
use std::path::PathBuf;

use silence_net::updater::{
    sha256_file, sign_manifest_bytes, verify_manifest_signature, ReleaseManifest, ReleaseTarget,
};

fn print_help() {
    eprintln!(
        "Usage:\n  \
         release-sign keygen\n  \
         release-sign manifest --version <VER> --repo <OWNER/REPO> --artifacts-dir <DIR> --signing-key <HEX> [--expected-pubkey <HEX>] [--notes <TEXT>] --out-dir <DIR>"
    );
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find_map(|w| {
        if w[0] == name {
            Some(w[1].clone())
        } else {
            None
        }
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_help();
        std::process::exit(2);
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
        }
        "keygen" => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("OS RNG failed");
            let seed_hex = hex::encode(seed);
            let (_, pubkey_hex) =
                sign_manifest_bytes(&seed_hex, b"keygen-check").expect("key derivation failed");

            println!("Generated Ed25519 Release Signing Keypair:\n");
            println!("GitHub Actions SECRET  -> SILENCECORD_RELEASE_SIGNING_KEY={seed_hex}");
            println!("GitHub Actions VARIABLE -> SILENCECORD_RELEASE_PUBKEY={pubkey_hex}\n");
            println!("Keep SILENCECORD_RELEASE_SIGNING_KEY secret and save an offline backup.");
        }
        "manifest" => {
            let version = flag_value(&args, "--version")
                .map(|v| v.trim_start_matches(['v', 'V']).to_string())
                .unwrap_or_else(|| {
                    eprintln!("Error: --version is required");
                    std::process::exit(2);
                });
            let repo = flag_value(&args, "--repo").unwrap_or_else(|| {
                eprintln!("Error: --repo is required");
                std::process::exit(2);
            });
            let artifacts_dir = PathBuf::from(flag_value(&args, "--artifacts-dir").unwrap_or_else(
                || {
                    eprintln!("Error: --artifacts-dir is required");
                    std::process::exit(2);
                },
            ));
            let signing_key = flag_value(&args, "--signing-key").unwrap_or_else(|| {
                eprintln!("Error: --signing-key is required");
                std::process::exit(2);
            });
            let expected_pubkey = flag_value(&args, "--expected-pubkey");
            let notes = flag_value(&args, "--notes")
                .unwrap_or_else(|| format!("SilenceCord v{version}"));
            let out_dir = PathBuf::from(flag_value(&args, "--out-dir").unwrap_or_else(|| {
                eprintln!("Error: --out-dir is required");
                std::process::exit(2);
            }));

            let known_artifacts = [
                ("silencecord-client-macos-arm64.tar.gz", "macos-arm64", "tar.gz"),
                ("silencecord-client-macos-x86_64.tar.gz", "macos-x86_64", "tar.gz"),
                ("silencecord-client-linux-x86_64.tar.gz", "linux-x86_64", "tar.gz"),
                ("silencecord-client-windows-x86_64.zip", "windows-x86_64", "zip"),
            ];

            let mut targets = BTreeMap::new();
            for (filename, target_key, archive) in known_artifacts {
                let path = artifacts_dir.join(filename);
                if !path.exists() {
                    continue;
                }
                let size = std::fs::metadata(&path).expect("stat artifact").len();
                let sha256 = sha256_file(&path).expect("hash artifact");
                let url = format!(
                    "https://github.com/{repo}/releases/download/v{version}/{filename}"
                );
                targets.insert(
                    target_key.to_string(),
                    ReleaseTarget {
                        url,
                        sha256,
                        size,
                        archive: archive.to_string(),
                    },
                );
            }
            if targets.is_empty() {
                eprintln!(
                    "Error: no silencecord-client archives found in {}",
                    artifacts_dir.display()
                );
                std::process::exit(1);
            }

            let released_at = chrono::Utc::now().to_rfc3339();
            let manifest = ReleaseManifest {
                version: version.clone(),
                released_at,
                notes,
                targets,
            };
            let manifest_bytes =
                serde_json::to_vec_pretty(&manifest).expect("serialize release manifest");

            let (sig_hex, derived_pubkey) =
                sign_manifest_bytes(&signing_key, &manifest_bytes).expect("sign manifest");
            if let Some(expected) = expected_pubkey.filter(|s| !s.trim().is_empty()) {
                if !derived_pubkey.eq_ignore_ascii_case(expected.trim()) {
                    eprintln!(
                        "Error: signing key pubkey ({derived_pubkey}) does not match --expected-pubkey ({})",
                        expected.trim()
                    );
                    std::process::exit(1);
                }
            }
            verify_manifest_signature(&derived_pubkey, &manifest_bytes, &sig_hex)
                .expect("self-verify manifest signature");

            std::fs::create_dir_all(&out_dir).expect("create out-dir");
            let manifest_path = out_dir.join("release-manifest.json");
            let sig_path = out_dir.join("release-manifest.json.sig");
            std::fs::write(&manifest_path, &manifest_bytes).expect("write release-manifest.json");
            std::fs::write(&sig_path, &sig_hex).expect("write release-manifest.json.sig");
            println!(
                "Signed release manifest v{version} ({} target(s)) -> {}",
                manifest.targets.len(),
                manifest_path.display()
            );
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_help();
            std::process::exit(2);
        }
    }
}
