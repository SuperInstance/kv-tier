//! SHA-256 KATs against the FIPS 180-4 / NIST published vectors, plus the
//! 64-byte boundary cases pinned against an independent implementation
//! (coreutils sha256sum) on the build box.

use kv_tier::sha256::{sha256, sha256_hex, Sha256};

#[test]
fn nist_empty() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn nist_abc() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn nist_1m_a() {
    let long = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&long),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // Streaming the same input in 1000-byte legs must agree (this is how
    // multi-GiB blobs are hashed).
    let mut h = Sha256::new();
    for chunk in long.chunks(1000) {
        h.update(chunk);
    }
    assert_eq!(hexs(&h.finish()), sha256_hex(&long));
}

#[test]
fn boundary_64byte_exact_block() {
    // Exactly one 64-byte compression block, no padding spill.
    let d = vec![b'a'; 64];
    assert_eq!(
        sha256_hex(&d),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
}

#[test]
fn boundary_padding_single_vs_double_tail() {
    // 55 B: padding fits the current block; 56 B: padding spills a second.
    let a = vec![b'a'; 55];
    let b = vec![b'a'; 56];
    assert_eq!(
        sha256_hex(&a),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    assert_eq!(
        sha256_hex(&b),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
}

#[test]
fn short_vectors() {
    // "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" (448 bits).
    assert_eq!(
        sha256_hex(br#"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"#),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(sha256(&[]).len(), 32);
}

fn hexs(d: &[u8; 32]) -> String {
    kv_tier::sha256::hex(d)
}
