use memoria::*;
struct Dictionary;
impl References for Dictionary {
    fn source(&self, id: u32) -> bool {
        id == 0x12345678
    }
    fn time(&self, id: u32) -> bool {
        id == 0x87654321
    }
}
fn record() -> Datagram {
    let mut metadata = Metadata::default();
    metadata.set(Importance::Useful);
    metadata.set(Priority::P0);
    metadata.set(Durability::Enduring);
    metadata.set(NodeKind::Decision);
    metadata.set(MaintenanceState::Stale);
    Datagram {
        metadata,
        source: 0x12345678,
        time: 0x87654321,
        payload: "☀".into(),
    }
}
#[test]
fn golden_wire() {
    let n = record();
    let bytes = [
        2, 0x30, 8, 0x80, 0x43, 0x21, 0x78, 0x56, 0x34, 0x12, 0x21, 0x43, 0x65, 0x87, 2, 3, 0xe2,
        0x98, 0x80,
    ];
    assert_eq!(n.encode(&Dictionary).unwrap(), bytes);
    assert_eq!(Datagram::decode(&bytes, &Dictionary), Ok(n));
}
#[test]
fn every_length_and_utf8_boundaries() {
    let mut n = record();
    n.source = 0;
    n.time = 0;
    for len in 0..=241 {
        n.payload = "x".repeat(len);
        match len {
            0 => assert_eq!(n.encode(&Dictionary), Err(Error::Empty)),
            241 => assert_eq!(n.encode(&Dictionary), Err(Error::Length)),
            _ => {
                let b = n.encode(&Dictionary).unwrap();
                assert_eq!(b.len(), 16 + len);
                assert_eq!(Datagram::decode(&b, &Dictionary).unwrap(), n);
            }
        }
    }
    n.payload = "☀".repeat(80);
    assert_eq!(n.encode(&Dictionary).unwrap().len(), 256);
    n.payload.push('x');
    assert_eq!(n.encode(&Dictionary), Err(Error::Length));
    n.payload = "  \n".into();
    assert_eq!(n.encode(&Dictionary), Err(Error::Empty));
}
#[test]
fn reject_corrupt_legacy_or_dangling() {
    let b = record().encode(&Dictionary).unwrap();
    for i in 0..b.len() {
        assert!(Datagram::decode(&b[..i], &Dictionary).is_err());
    }
    for v in 0..=255 {
        if v != 2 {
            let mut x = b.clone();
            x[14] = v;
            assert_eq!(Datagram::decode(&x, &Dictionary), Err(Error::Version(v)));
        }
    }
    for (at, value) in [
        (0, 0),
        (0, 14),
        (5, 255),
        (6, 0),
        (10, 0),
        (15, 2),
        (15, 4),
        (16, 255),
    ] {
        let mut x = b.clone();
        x[at] = value;
        assert!(Datagram::decode(&x, &Dictionary).is_err());
    }
    let mut x = b.clone();
    x.push(0);
    assert!(Datagram::decode(&x, &Dictionary).is_err());
    let mut empty = [0; 16];
    empty[14] = 2;
    assert_eq!(Datagram::decode(&empty, &Dictionary), Err(Error::Empty));
    let mut huge = [0; 257];
    huge[14] = 2;
    huge[15] = 241;
    assert_eq!(Datagram::decode(&huge, &Dictionary), Err(Error::Length));
}
#[test]
fn logical_ranges_and_categories() {
    for n in 0..=255 {
        let v = Field::Durability.logical(n);
        assert_eq!(v.is_ok(), (1..=4).contains(&n));
        if let Ok(v) = v {
            assert_eq!(v.logical(), n);
            assert_eq!(v.code(), n - 1);
        }
    }
    let m = record().metadata;
    assert!(!Predicate::Between(NodeKind::Note.into(), NodeKind::Principle.into()).matches(m));
    for p in 0..=u16::MAX {
        let mut bytes = [0; 6];
        bytes[0] = (p & 1) as u8;
        bytes[4..].copy_from_slice(&p.to_le_bytes());
        assert_eq!(Metadata::decode(bytes).is_ok(), p <= PRESENCE_MASK);
    }
}
