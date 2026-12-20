use memoria::*;
use Predicate::*;

const OFFSETS: [u32; 29] = [
    0, 2, 4, 7, 9, 12, 15, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 39, 41, 43, 45, 48, 50, 52, 54,
    56, 58, 60, 62,
];
const MAX: [u8; 29] = [
    3, 2, 5, 3, 5, 5, 5, 3, 3, 3, 2, 3, 3, 2, 3, 3, 5, 3, 3, 3, 5, 3, 3, 3, 3, 3, 3, 3, 3,
];

fn options(f: Field) -> impl Iterator<Item = Option<Value>> {
    let min = u8::from(f == Field::Importance);
    std::iter::once(None).chain((min..=MAX[f as usize]).map(move |c| Some(f.value(c).unwrap())))
}
fn put(node: &mut Metadata, f: Field, v: Option<Value>) {
    match v {
        Some(x) => node.set(x),
        None => node.clear(f),
    }
}
fn raw(p: u32, b: u64) -> [u8; 13] {
    let mut bytes = [1; 13];
    bytes[1..5].copy_from_slice(&p.to_le_bytes());
    bytes[5..].copy_from_slice(&b.to_le_bytes());
    bytes
}

#[test]
fn wire_contract_and_all_invalid_codes() {
    let mut used = 0;
    let mut full = Metadata::default();
    for (i, f) in Field::ALL.into_iter().enumerate() {
        assert_eq!(f as usize, i);
        assert_eq!(f.offset(), OFFSETS[i]);
        assert_eq!(f.presence(), 1 << i);
        assert_eq!(used & f.mask(), 0);
        used |= f.mask();
        if i == 20 {
            assert_eq!(used, WEIGHT_MASK);
        }
        full.set(f.value(MAX[i]).unwrap());
        for code in 0..=u8::MAX {
            let valid = (u8::from(i == 0)..=MAX[i]).contains(&code);
            assert_eq!(f.value(code).is_ok(), valid);
            if u64::from(code) >= 1 << f.width() {
                continue;
            }
            let bits = u64::from(code) << OFFSETS[i];
            let decoded = Metadata::decode(raw(1 << i, bits));
            if valid {
                let node = decoded.unwrap();
                assert_eq!(node.get(f).unwrap().code(), code);
                assert_eq!(node.encode(), raw(1 << i, bits));
            } else {
                assert_eq!(decoded, Err(Error::ReservedCode(f, code)));
            }
            if code != 0 {
                assert_eq!(
                    Metadata::decode(raw(0, bits)),
                    Err(Error::AbsentWithPayload(f))
                );
            }
        }
    }
    assert_eq!(used, u64::MAX);
    assert_eq!(full.metacognitive_word(), u16::MAX);
    assert_eq!(full.presence(), PRESENCE_MASK);
    for v in 0..=255 {
        if v != 1 {
            let mut b = full.encode();
            b[0] = v;
            assert_eq!(Metadata::decode(b), Err(Error::Version(v)));
        }
    }
    for reserved in 1..8 {
        assert_eq!(
            Metadata::decode(raw(reserved << 29, 0)),
            Err(Error::ReservedPresence(reserved << 29))
        );
    }
    for f in Field::ALL {
        for v in options(f) {
            let mut node = full;
            put(&mut node, f, v);
            assert_eq!(node.get(f), v);
            assert_eq!((node.bits() ^ full.bits()) & !f.mask(), 0);
            assert_eq!((node.presence() ^ full.presence()) & !f.presence(), 0);
            assert_eq!(Metadata::decode(node.encode()), Ok(node));
        }
    }
}
#[test]
fn all_pairs_including_absence() {
    for (i, a) in Field::ALL.into_iter().enumerate() {
        for &b in &Field::ALL[..i] {
            for x in options(a) {
                for y in options(b) {
                    let mut node = Metadata::default();
                    put(&mut node, a, x);
                    put(&mut node, b, y);
                    let read = Metadata::decode(node.encode()).unwrap();
                    assert_eq!((read.get(a), read.get(b)), (x, y));
                    assert_eq!(
                        read.presence().count_ones(),
                        x.is_some() as u32 + y.is_some() as u32
                    );
                }
            }
        }
    }
}

#[test]
fn priorities_and_state_interactions() {
    let mut n = Metadata::default();
    let urgent = All(vec![
        Equal(Priority::P0.into()),
        Between(Confidence::Strong.into(), Confidence::Verified.into()),
        Any(vec![
            Unknown(Field::ConflictState),
            Equal(ConflictState::Resolved.into()),
        ]),
        Equal(AttentionState::Pinned.into()),
    ]);
    n.set(Confidence::Strong);
    n.set(AttentionState::Pinned);
    assert!(!urgent.matches(n));
    let before = n.bits();
    n.set(Priority::P0);
    assert_eq!(before, n.bits());
    assert!(urgent.matches(n));
    n.set(ConflictState::Detected);
    assert!(!urgent.matches(n));
    n.set(ConflictState::Resolved);
    assert!(urgent.matches(n));
    n.set(Priority::P2);
    assert!(!urgent.matches(n));
    assert!(!Between(Priority::P2.into(), Priority::P0.into()).matches(n));
    assert!(!Between(Priority::P0.into(), Confidence::Verified.into()).matches(n));
    assert!(!All(vec![Unknown(Field::Priority), Equal(Priority::P2.into())]).matches(n));
}
#[test]
fn seeded_records_match_unpacked_reference() {
    let mut seed = 0x17af0988u32;
    for sample in 0..1024 {
        let mut n = Metadata::default();
        let mut expected = [None; 29];
        for f in Field::ALL {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let count = options(f).count();
            let index = match sample {
                0 => 0,
                1 => 1,
                2 => count - 1,
                _ => seed as usize % count,
            };
            let value = options(f).nth(index).unwrap();
            expected[f as usize] = value.map(Value::code);
            put(&mut n, f, value);
        }
        let read = Metadata::decode(n.encode()).unwrap();
        for f in Field::ALL {
            assert_eq!(read.get(f).map(Value::code), expected[f as usize]);
        }
        let query = All(vec![
            Between(Confidence::Plausible.into(), Confidence::Verified.into()),
            Any(vec![
                Unknown(Field::Priority),
                Equal(ProcessingState::Enriched.into()),
            ]),
        ]);
        assert_eq!(
            query.matches(read),
            expected[6] >= Some(3) && (expected[1].is_none() || expected[21] == Some(2))
        );
    }
}

#[test]
fn simultaneous_updates_are_atomic() {
    let mut base = Metadata::default();
    base.set(Priority::P1);
    base.set(ResolutionState::Partial);
    let mut left = base;
    left.clear(Field::Priority);
    left.set(ResolutionState::Resolved);
    let mut right = base;
    right.set(Priority::P0);
    right.set(ResolutionState::Reopened);
    assert_eq!(
        Metadata::merge(base, left, right),
        Err(vec![Field::Priority, Field::ResolutionState])
    );
    assert_eq!(Metadata::merge(base, left, left), Ok(left));
    assert_eq!(Metadata::merge(base, base, left), Ok(left));
}
