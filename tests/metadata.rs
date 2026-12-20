use memoria::*;
use Predicate::*;

const OFFSETS: [u32; 14] = [0, 2, 4, 6, 8, 10, 12, 14, 16, 20, 23, 26, 28, 30];
const MAX: [u8; 14] = [3, 2, 3, 3, 3, 3, 3, 3, 15, 7, 7, 3, 3, 3];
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
fn raw(p: u16, b: u32) -> [u8; 6] {
    let mut bytes = [0; 6];
    bytes[4..].copy_from_slice(&p.to_le_bytes());
    bytes[..4].copy_from_slice(&b.to_le_bytes());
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
        if i == 7 {
            assert_eq!(used, 0xffff);
        }
        full.set(f.value(MAX[i]).unwrap());
        for code in 0..=u8::MAX {
            let valid = (u8::from(i == 0)..=MAX[i]).contains(&code);
            assert_eq!(f.value(code).is_ok(), valid);
            if u32::from(code) >= 1 << f.width() {
                continue;
            }
            let bits = u32::from(code) << OFFSETS[i];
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
    assert_eq!(used, u32::MAX);
    assert_eq!(full.encode(), [0xfb, 255, 255, 255, 255, 63]);
    assert_eq!(full.presence(), PRESENCE_MASK);
    for reserved in 1..4 {
        assert_eq!(
            Metadata::decode(raw(reserved << 14, 0)),
            Err(Error::ReservedPresence(reserved << 14))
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
            Unknown(Field::MaintenanceState),
            Equal(MaintenanceState::Current.into()),
        ]),
        Equal(NodeKind::Task.into()),
    ]);
    n.set(Confidence::Strong);
    n.set(NodeKind::Task);
    assert!(!urgent.matches(n));
    let before = n.bits();
    n.set(Priority::P0);
    assert_eq!(before, n.bits());
    assert!(urgent.matches(n));
    n.set(MaintenanceState::Stale);
    assert!(!urgent.matches(n));
    n.set(MaintenanceState::Current);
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
        let mut expected = [None; 14];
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
            Any(vec![Unknown(Field::Priority), Equal(NodeKind::Idea.into())]),
        ]);
        assert_eq!(
            query.matches(read),
            expected[5] >= Some(1) && (expected[1].is_none() || expected[8] == Some(2))
        );
    }
}

#[test]
fn simultaneous_updates_are_atomic() {
    let mut base = Metadata::default();
    base.set(Priority::P1);
    base.set(MaintenanceState::ReviewNeeded);
    let mut left = base;
    left.clear(Field::Priority);
    left.set(MaintenanceState::Current);
    let mut right = base;
    right.set(Priority::P0);
    right.set(MaintenanceState::Superseded);
    assert_eq!(
        Metadata::merge(base, left, right),
        Err(vec![Field::Priority, Field::MaintenanceState])
    );
    assert_eq!(Metadata::merge(base, left, left), Ok(left));
    assert_eq!(Metadata::merge(base, base, left), Ok(left));
}
