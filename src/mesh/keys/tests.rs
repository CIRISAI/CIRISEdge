//! Tests of the node's static link keys. Run with `-- mesh::keys`.

use std::path::Path;

use super::*;

fn seed_file(dir: &Path, bytes: &[u8], mode: u32) -> PathBuf {
    let p = dir.join("link_seed");
    std::fs::write(&p, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let _ = mode;
    p
}

fn custody(p: &Path) -> StaticKeySource {
    StaticKeySource::EdgeCustody {
        path: p.to_path_buf(),
    }
}

fn pubkey(s: StaticKeySource) -> [u8; STATIC_PUBLIC_LEN] {
    s.resolve().unwrap().public()
}

/// Catches a seed file that does not give the same key twice.
#[test]
fn a_seed_file_resolves_to_the_same_public_key_twice() {
    let d = tempfile::tempdir().unwrap();
    let p = seed_file(d.path(), &[9u8; 32], 0o600);
    assert_eq!(pubkey(custody(&p)), pubkey(custody(&p)));
}

/// Catches a mint that rotates the key on the second resolve.
#[test]
fn a_missing_file_is_minted_once_and_read_back_the_second_time() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("link_seed");
    let first = pubkey(custody(&p));
    assert_eq!(std::fs::read(&p).unwrap().len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(pubkey(custody(&p)), first);
}

/// Catches a wrong-length file being regenerated or touched.
#[test]
fn a_wrong_length_file_is_refused_and_left_untouched() {
    for len in [31usize, 33, 0] {
        let d = tempfile::tempdir().unwrap();
        let bytes = vec![7u8; len];
        let p = seed_file(d.path(), &bytes, 0o600);
        let Err(e) = custody(&p).resolve() else {
            panic!("a {len}-byte file was accepted");
        };
        assert_eq!(e.token(), "link_keys_seed_wrong_length");
        assert_eq!(std::fs::read(&p).unwrap(), bytes, "the file changed");
    }
}

/// Catches a seed file that others can read.
#[cfg(unix)]
#[test]
fn a_world_or_group_readable_file_is_refused_and_left_untouched() {
    for mode in [0o644, 0o640, 0o604, 0o660] {
        let d = tempfile::tempdir().unwrap();
        let p = seed_file(d.path(), &[5u8; 32], mode);
        let Err(e) = custody(&p).resolve() else {
            panic!("mode {mode:o} was accepted");
        };
        assert_eq!(e.token(), "link_keys_seed_permissions");
        assert_eq!(std::fs::read(&p).unwrap(), vec![5u8; 32]);
    }
}

/// Catches a host seed and a file seed that disagree.
#[test]
fn a_host_seed_and_a_file_with_the_same_bytes_give_the_same_key() {
    let d = tempfile::tempdir().unwrap();
    let p = seed_file(d.path(), &[0x42u8; 32], 0o600);
    let from_seed = pubkey(StaticKeySource::Seed(Zeroizing::new([0x42u8; 32])));
    assert_eq!(from_seed, pubkey(custody(&p)));
    let soft: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&[0x42u8; 32]));
    assert_eq!(from_seed, pubkey(StaticKeySource::Custody(soft)));
}

const ID: [u8; 32] = [8; 32];

type Mutate = fn(&mut PinnedView);

fn view() -> PinnedView {
    PinnedView {
        reticulum_ed25519: [1; 32],
        reticulum_x25519: [2; 32],
        destination_hash: [3; 16],
        transit_xwing: Box::new([4; STATIC_PUBLIC_LEN]),
        onion_hop_xwing: Some(Box::new([5; STATIC_PUBLIC_LEN])),
    }
}

/// Catches a pin check that passes a differing member, or names the wrong one.
#[test]
fn check_pinned_passes_equal_views_and_names_each_differing_member() {
    assert!(check_pinned(&view(), &view(), &ID, &ID).is_ok());
    let cases: [(Mutate, &str); 6] = [
        (
            |v| v.reticulum_ed25519[0] ^= 1,
            "own_route_pinned_mismatch_reticulum_ed25519",
        ),
        (
            |v| v.reticulum_x25519[31] ^= 1,
            "own_route_pinned_mismatch_reticulum_x25519",
        ),
        (
            |v| v.destination_hash[15] ^= 1,
            "own_route_pinned_mismatch_destination_hash",
        ),
        (
            |v| v.transit_xwing[1215] ^= 1,
            "own_route_pinned_mismatch_transit_xwing",
        ),
        (
            |v| v.onion_hop_xwing = None,
            "own_route_pinned_mismatch_onion_hop_xwing",
        ),
        (
            |v| {
                if let Some(h) = v.onion_hop_xwing.as_mut() {
                    h[0] ^= 1;
                }
            },
            "own_route_pinned_mismatch_onion_hop_xwing",
        ),
    ];
    for (mutate, token) in cases {
        let mut row = view();
        mutate(&mut row);
        assert_eq!(
            check_pinned(&view(), &row, &ID, &ID).unwrap_err().token(),
            token
        );
        assert_eq!(
            check_pinned(&row, &view(), &ID, &ID).unwrap_err().token(),
            token
        );
    }
    // The row id is compared first, before any key.
    let mut row = view();
    row.reticulum_ed25519[0] ^= 1;
    assert_eq!(
        check_pinned(&view(), &row, &[1; 32], &[2; 32])
            .unwrap_err()
            .token(),
        "own_route_pinned_mismatch_row_id"
    );
    assert!(check_pinned(&view(), &view(), &[1; 32], &[2; 32]).is_err());
    // A hop key on the row only is a mismatch too.
    let mut own = view();
    own.onion_hop_xwing = None;
    assert_eq!(
        check_pinned(&own, &view(), &ID, &ID).unwrap_err().token(),
        "own_route_pinned_mismatch_onion_hop_xwing"
    );
    // The FIRST differing member is the one named.
    let mut row = view();
    row.destination_hash[0] ^= 1;
    row.transit_xwing[0] ^= 1;
    assert_eq!(
        check_pinned(&view(), &row, &ID, &ID).unwrap_err().token(),
        "own_route_pinned_mismatch_destination_hash"
    );
}

/// Catches a Debug that prints the seed, in any variant or in the node keys.
#[test]
fn debug_output_contains_no_byte_of_the_seed() {
    let seed = [0xabu8; 32];
    let d = tempfile::tempdir().unwrap();
    let p = seed_file(d.path(), &seed, 0o600);
    let soft: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&seed));
    let keys = NodeLinkKeys {
        transit: StaticKeySource::Seed(Zeroizing::new(seed)),
        onion_hop: Some(custody(&p)),
        own_route: OwnRoute::Pinned { row_id: [0xcd; 32] },
    };
    let texts = [
        format!("{:?}", StaticKeySource::Seed(Zeroizing::new(seed))),
        format!("{:?}", custody(&p)),
        format!("{:?}", StaticKeySource::Custody(soft)),
        format!("{keys:?}"),
        format!("{keys:#?}"),
    ];
    for t in texts {
        let low = t.to_lowercase();
        assert!(!low.contains(&hex::encode(seed)), "{t}");
        assert!(!low.contains("abab"), "{t}");
        assert!(!low.contains("171"), "decimal seed byte in {t}");
        assert!(low.contains("statickeysource"), "{t}");
    }
}
