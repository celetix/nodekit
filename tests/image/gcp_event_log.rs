use super::*;
const CCEL: &[u8] = include_bytes!("fixtures/gcp-binding/ccel.bin");

fn digest(text: &str) -> [u8; 48] {
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn originals() -> [[u8; 48]; 3] {
    [
        include_bytes!("fixtures/gcp-acpi/loader.bin").as_slice(),
        include_bytes!("fixtures/gcp-acpi/rsdp.bin").as_slice(),
        include_bytes!("fixtures/gcp-acpi/tables.bin").as_slice(),
    ]
    .map(|bytes| Sha384::digest(bytes).into())
}

fn cfv() -> [u8; 48] {
    digest(
        "98f78a03fdbd6f31e54b65dd0518b9a043b05c700339efb71ffae8335d6d1e60395dc5b0c719d5c1ccb41af64fd88849",
    )
}

#[test]
fn real_ccel_replays_each_register_without_promoting_it_to_expectations() {
    let log = Log::parse(CCEL).unwrap();
    for (actual, expected) in log.replay.iter().zip([
        "48ab35e114e8a9fc0e8c35ab171c457c36d40ae5f040c738e51cc4ba6cdf7c371a7d877ff3f12e2af3fd8745682f9693",
        "00fd57bacda0c91f6a075d84800f7f87c49f68880f3e591d98d6afd39fac905566a2622dc293fc865265f53e82532a94",
        "fbb7713f915f9409b6a398d263662c92919f1b385ffd22e60eeb1d00eafcbe8e9729bfd526fd416f027b78798195ee39",
        &"00".repeat(48),
    ]) { assert_eq!(*actual, digest(expected)); }
    log.check_profile(cfv(), &originals(), &[]).unwrap();
}

#[test]
fn original_order_and_contents_are_bound_not_just_an_acpi_label_search() {
    let log = Log::parse(CCEL).unwrap();
    for slot in 0..3 {
        let mut inputs = originals();
        inputs[slot][47] ^= 1;
        assert!(log.check_profile(cfv(), &inputs, &[]).is_err());
    }
    let mut wrong_order = originals();
    wrong_order.swap(0, 2);
    assert!(log.check_profile(cfv(), &wrong_order, &[]).is_err());
    assert!(log.check_profile([0; 48], &originals(), &[]).is_err());
}

#[test]
fn labels_and_preimages_are_not_authenticated_by_replay_alone() {
    let mut log = Log::parse(CCEL).unwrap();
    let before = log.replay;
    let event = log.events.iter_mut().find(|e| e.kind == 10).unwrap();
    event.kind = 0x8000_0002;
    event.data = b"Boot0000";
    assert_eq!(log.replay, before);
    assert!(log.check_profile(cfv(), &originals(), &[]).is_err());
    let mut log = Log::parse(CCEL).unwrap();
    log.events
        .iter_mut()
        .find(|e| e.kind == 0x8000_0001)
        .unwrap()
        .data = b"fake SecureBoot metadata";
    assert!(log.check_profile(cfv(), &originals(), &[]).is_err());
}

#[test]
fn unexpected_executable_or_runtime_events_cannot_be_ignored() {
    for register in 1..=4 {
        let mut log = Log::parse(CCEL).unwrap();
        log.events.push(Event {
            register,
            kind: 0x8000_0003,
            digest: [7; 48],
            data: b"extra executable",
        });
        assert!(log.check_profile(cfv(), &originals(), &[]).is_err());
    }
}

#[test]
fn no_action_cannot_hide_an_extended_event_or_forge_a_digest_bank() {
    // Header is one legacy SHA-1-framed specification event. Every following
    // record must carry exactly one declared SHA-384 digest.
    let first = 32 + usize::try_from(u32::from_le_bytes(CCEL[28..32].try_into().unwrap())).unwrap();
    for (offset, value) in [(first + 8, 0), (first + 8, 2), (first + 12, 11), (first, 5)] {
        let mut bytes = CCEL.to_vec();
        bytes[offset] = value;
        assert!(Log::parse(&bytes).is_err());
    }
    let log = Log::parse(CCEL).unwrap();
    let event = log.events.iter().find(|event| event.kind == 10).unwrap();
    let position = CCEL
        .windows(48)
        .position(|bytes| bytes == event.digest)
        .unwrap();
    let mut bytes = CCEL.to_vec();
    bytes[position - 10..position - 6].copy_from_slice(&3u32.to_le_bytes());
    assert!(Log::parse(&bytes).is_err());
}

#[test]
fn padding_lengths_and_work_are_bounded() {
    assert!(Log::parse(&[]).is_err());
    assert!(Log::parse(&vec![0; MAX_LOG + 1]).is_err());
    for length in 0..80 {
        let _ = Log::parse(&CCEL[..length]);
    }
    let mut bytes = CCEL.to_vec();
    *bytes.last_mut().unwrap() = 1;
    assert!(Log::parse(&bytes).is_err());
    let log = Log::parse(CCEL).unwrap();
    let last = log.events.last().unwrap();
    let used = last.data.as_ptr().addr() - CCEL.as_ptr().addr() + last.data.len();
    assert_eq!(Log::parse(&CCEL[..used]).unwrap().replay, log.replay);
    let mut padded = CCEL[..used].to_vec();
    padded.extend([255; 64]);
    assert_eq!(Log::parse(&padded).unwrap().replay, log.replay);
    padded.push(0);
    assert!(Log::parse(&padded).is_err());
    // Zero-valued data at the end of a complete event is not allocation padding.
    let mut extended = CCEL[..used].to_vec();
    extended.extend(4u32.to_le_bytes());
    extended.extend(10u32.to_le_bytes());
    extended.extend(1u32.to_le_bytes());
    extended.extend(12u16.to_le_bytes());
    extended.extend([7; 48]);
    extended.extend(4u32.to_le_bytes());
    extended.extend([0; 4]);
    let mut padded = extended.clone();
    padded.extend([0; 64]);
    assert_eq!(parse_log(&padded).unwrap().compact, extended);
    let mut bad = CCEL.to_vec();
    bad[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Log::parse(&bad).is_err());
    let first = 32 + usize::try_from(u32::from_le_bytes(CCEL[28..32].try_into().unwrap())).unwrap();
    let size = usize::try_from(u32::from_le_bytes(
        CCEL[first + 62..first + 66].try_into().unwrap(),
    ))
    .unwrap();
    let mut too_many = CCEL[..first].to_vec();
    for _ in 0..=MAX_EVENTS {
        too_many.extend_from_slice(&CCEL[first..first + 66 + size]);
    }
    assert!(
        Log::parse(&too_many)
            .err()
            .unwrap()
            .to_string()
            .contains("event count exceeds")
    );
    let mut bad = CCEL.to_vec();
    bad[first + 62..first + 66].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Log::parse(&bad).is_err());
}

#[test]
fn configuration_roles_cannot_shift_to_hide_an_acpi_buffer() {
    let mut log = Log::parse(CCEL).unwrap();
    let index = log
        .events
        .iter()
        .position(|event| event.kind == 10)
        .unwrap();
    log.events.remove(index);
    assert!(log.check_profile(cfv(), &originals(), &[]).is_err());
    let mut log = Log::parse(CCEL).unwrap();
    let index = log
        .events
        .iter()
        .position(|event| event.kind == 10)
        .unwrap();
    log.events.swap(index, index + 1);
    assert!(log.check_profile(cfv(), &originals(), &[]).is_err());
}
