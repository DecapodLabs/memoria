//! Authoritative NIST FIPS 180-4 SHA-256 and IEEE 802.3 CRC-32 cryptographic
//! reference-vector conformance tests for `memoria_core::codec::{sha256_hex, crc32}`.
//!
//! Because `memoria-core` implements SHA-256 and CRC-32 in pure zero-dependency Rust
//! (`#![forbid(unsafe_code)]`), these vectors pin exact byte-level conformance across
//! canonical short/multi-block inputs, 64-byte SHA-256 block-padding boundaries
//! (55, 56, 63, 64, 128 bytes), the 1,000,000-byte FIPS 180-4 repetition vector,
//! IEEE 802.3 CRC-32 standard check values, and single-bit flip avalanche controls.

use memoria_core::codec::{crc32, git_object_oid_sha1, git_object_oid_sha256, sha1_hex, sha256_hex};

fn hamming_distance_hex(a: &str, b: &str) -> u32 {
    assert_eq!(a.len(), b.len());
    a.as_bytes()
        .chunks_exact(2)
        .zip(b.as_bytes().chunks_exact(2))
        .map(|(ab, bb)| {
            let av = u8::from_str_radix(std::str::from_utf8(ab).unwrap(), 16).unwrap();
            let bv = u8::from_str_radix(std::str::from_utf8(bb).unwrap(), 16).unwrap();
            (av ^ bv).count_ones()
        })
        .sum()
}

#[test]
fn sha256_nist_fips_180_4_canonical_vectors() {
    // Empty message
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // One-block message ("abc")
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // 448-bit (56-byte) two-block message
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // 896-bit (112-byte) multi-block message
    assert_eq!(
        sha256_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
              ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
}

#[test]
fn sha256_block_padding_boundaries() {
    // 55 bytes: fits in 1 block (55 + 1 byte 0x80 + 8-byte length = 64 bytes)
    assert_eq!(
        sha256_hex(&vec![b'A'; 55]),
        "8963cc0afd622cc7574ac2011f93a3059b3d65548a77542a1559e3d202e6ab00"
    );

    // 56 bytes: spills into 2 blocks (56 + 1 = 57 > 56)
    assert_eq!(
        sha256_hex(&vec![b'A'; 56]),
        "6ea719cefa4b31862035a7fa606b7cc3602f46231117d135cc7119b3c1412314"
    );

    // 63 bytes: 0x80 at byte 63, length in second block
    assert_eq!(
        sha256_hex(&vec![b'A'; 63]),
        "1b58d00f5b1fbd2a1884d666a2be33c2fa7463dff32cd60ef200c0f750a6b70f"
    );

    // 64 bytes: exact single-block input requiring full padding block
    assert_eq!(
        sha256_hex(&vec![b'A'; 64]),
        "d53eda7a637c99cc7fb566d96e9fa109bf15c478410a3f5eb4d4c4e26cd081f6"
    );

    // 128 bytes: exact two-block input requiring full third padding block
    assert_eq!(
        sha256_hex(&vec![b'A'; 128]),
        "b6ac3cc10386331c765f04f041c147d0f278f2aed8eaa021e2d0057fc6f6ff9e"
    );
}

#[test]
fn sha256_one_million_a_fips_vector() {
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_single_bit_flip_avalanche_negative_controls() {
    let base = b"memoria-core deterministic content digest reference input";
    let base_digest = sha256_hex(base);
    assert_eq!(base_digest.len(), 64);
    assert!(
        base_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "sha256_hex must emit lowercase 64-char hex"
    );
    assert_eq!(sha256_hex(base), base_digest, "sha256_hex must be deterministic");

    let mut total_hamming: u64 = 0;
    let mut flips: u64 = 0;
    for byte_idx in [0usize, 1, 7, 15, 31, base.len() / 2, base.len() - 1] {
        for bit in 0..8u8 {
            let mut mutated = base.to_vec();
            mutated[byte_idx] ^= 1u8 << bit;
            let mutated_digest = sha256_hex(&mutated);
            assert_ne!(
                mutated_digest, base_digest,
                "single-bit flip at byte {byte_idx} bit {bit} must alter SHA-256 digest"
            );
            let dist = hamming_distance_hex(&base_digest, &mutated_digest);
            assert!(
                dist >= 80,
                "expected strong avalanche (>= 80 / 256 bits) at byte {byte_idx} bit {bit}, got {dist}"
            );
            total_hamming += u64::from(dist);
            flips += 1;
        }
    }
    let avg_bits = total_hamming / flips;
    assert!(
        (110..=146).contains(&avg_bits),
        "average single-bit avalanche should cluster near 128 bits, got {avg_bits}"
    );
}

#[test]
fn crc32_ieee_802_3_reference_vectors() {
    // Empty input
    assert_eq!(crc32(b""), 0x0000_0000);

    // Canonical IEEE 802.3 / ISO 3309 / RFC 1952 check value ("123456789")
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

    // All 256 byte values 0x00..=0xFF
    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    assert_eq!(crc32(&all_bytes), 0x2905_8C73);
}

#[test]
fn crc32_single_bit_flip_negative_controls() {
    let base = b"123456789";
    let expected = crc32(base);
    assert_eq!(expected, 0xCBF4_3926);

    for byte_idx in 0..base.len() {
        for bit in 0..8u8 {
            let mut mutated = base.to_vec();
            mutated[byte_idx] ^= 1u8 << bit;
            assert_ne!(
                crc32(&mutated),
                expected,
                "single-bit flip at byte {byte_idx} bit {bit} must change IEEE 802.3 CRC-32"
            );
        }
    }

    // Trailing zero byte changes CRC-32 (length sensitivity)
    let mut extended = base.to_vec();
    extended.push(0);
    assert_ne!(crc32(&extended), expected);
}

#[test]
fn sha1_fips_180_4_and_rfc_3174_canonical_vectors() {
    // Empty message
    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");

    // One-block message ("abc")
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");

    // 448-bit (56-byte) two-block message
    assert_eq!(
        sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );

    // 896-bit (112-byte) multi-block message
    assert_eq!(
        sha1_hex(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
              ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "a49b2446a02c645bf419f995b67091253a04a259"
    );

    // 1,000,000 repetitions of 'a' (FIPS 180-4 / RFC 3174 test 3)
    assert_eq!(
        sha1_hex(&vec![b'a'; 1_000_000]),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );

    // Canonical Git empty blob & empty tree OIDs (SHA-1 and SHA-256)
    assert_eq!(
        git_object_oid_sha1("blob", b""),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    assert_eq!(
        git_object_oid_sha1("tree", b""),
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    );
    assert_eq!(
        git_object_oid_sha1("blob", b"what is up, doc?"),
        "bd9dbf5aae1a3862dd1526723246b20206e5fc37"
    );
    assert_eq!(
        git_object_oid_sha256("blob", b""),
        "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
    );
    assert_eq!(
        git_object_oid_sha256("tree", b""),
        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
    );
}

#[test]
fn sha1_single_bit_flip_avalanche_negative_controls() {
    let base = b"memoria-core git object store oid verification vector";
    let base_digest = sha1_hex(base);
    assert_eq!(base_digest.len(), 40);
    assert!(base_digest
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    for byte_idx in [0usize, 1, 15, base.len() / 2, base.len() - 1] {
        for bit in 0..8u8 {
            let mut mutated = base.to_vec();
            mutated[byte_idx] ^= 1u8 << bit;
            assert_ne!(sha1_hex(&mutated), base_digest);
        }
    }
}
