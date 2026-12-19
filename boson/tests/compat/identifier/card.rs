// Java/Rust Card compatibility tests.

use std::{
    collections::HashMap,
    env,
    path::{Path, PathBuf},
    process::Command,
    time::UNIX_EPOCH,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use boson::did::Card;
use boson::{CryptoIdentity, Identity};

const JAVA_PROBE: &str = "tests/compat/identifier/java/CardCompatProbe.java";

fn find_java_classpath() -> Option<String> {
    if let Ok(classpath) = env::var("BOSON_JAVA_COMPAT_CLASSPATH") {
        if !classpath.trim().is_empty() {
            return Some(classpath);
        }
    }

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib = manifest.join("../../boson-3.2.1/lib");
    if lib.is_dir() {
        return Some(format!("{}/*", lib.to_string_lossy()));
    }
    None
}

fn parse_lines(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[test]
fn rust_card_cbor_is_readable_by_java() {
    let Some(classpath) = find_java_classpath() else {
        eprintln!(
            "skipping Java Card compatibility test: set BOSON_JAVA_COMPAT_CLASSPATH \
             or provide boson-3.2.1/lib"
        );
        return;
    };

    let java = env::var("JAVA_HOME")
        .ok()
        .map(|home| PathBuf::from(home).join("bin/java"))
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from("java"));

    let identity = CryptoIdentity::new();
    let card = Card::builder(identity.clone())
        .with_credential_by_claims(
            "profile",
            "BosonProfile",
            HashMap::from([("name", "testing")]),
        )
        .expect("add profile credential")
        .build()
        .expect("build Card");

    let cbor = card.to_bytes().expect("serialize Card as CBOR");

    println!("hex: {}", hex::encode(&cbor));

    let encoded = STANDARD.encode(&cbor);
    let probe = Path::new(env!("CARGO_MANIFEST_DIR")).join(JAVA_PROBE);

    println!("encoded: {}", encoded);

    let output = Command::new(java)
        .arg("-cp")
        .arg(classpath)
        .arg(probe)
        .arg(encoded)
        .output()
        .expect("run Java Card compatibility probe");

    assert!(
        output.status.success(),
        "Java probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let java_values = parse_lines(&String::from_utf8_lossy(&output.stdout));
    let profile = card
        .credential("profile")
        .expect("Rust profile credential should exist");
    let signed_at = card
        .signed_at()
        .expect("Rust Card should have signedAt")
        .duration_since(UNIX_EPOCH)
        .expect("signedAt after epoch")
        .as_millis()
        .to_string();

    let rust_values: HashMap<String, String> = HashMap::from([
        ("id".to_string(), identity.id().to_base58()),
        (
            "credentials".to_string(),
            card.credentials().len().to_string(),
        ),
        ("services".to_string(), card.services().len().to_string()),
        ("cardGenuine".to_string(), card.is_genuine().to_string()),
        (
            "signature".to_string(),
            STANDARD.encode(card.signature()),
        ),
        ("signedAt".to_string(), signed_at),
        ("credentialId".to_string(), profile.id().to_string()),
        (
            "credentialTypes".to_string(),
            profile.types().join(","),
        ),
        (
            "credentialName".to_string(),
            profile
                .subject()
                .claim::<String>("name")
                .unwrap_or_default(),
        ),
        (
            "credentialGenuine".to_string(),
            profile.is_genuine().to_string(),
        ),
    ]);

    for (key, value) in &rust_values {
        println!(">> key: {key}");
        println!(">> java value: {:?}", java_values.get(key));
        println!(">> rust value: {:?}", Some(value));

        assert_eq!(
            java_values.get(key),
            Some(value),
            "Java/Rust public API mismatch for Card field '{key}'"
        );
    }

    assert_eq!(
        java_values.get("id"),
        Some(&identity.id().to_base58()),
        "Java Card id does not match Rust identity"
    );
    assert_eq!(
        java_values.get("cardGenuine"),
        Some(&"true".to_string()),
        "Java did not verify the Rust-signed Card"
    );
    assert_eq!(
        java_values.get("credentialGenuine"),
        Some(&"true".to_string()),
        "Java did not verify the Rust-signed profile credential"
    );
}
