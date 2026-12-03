use super::*;

fn package(op: &[u8], body: &[u8]) -> Vec<u8> {
    for extra in 0..=3 {
        let length = body.len() + extra + 1;
        let limit = if extra == 0 {
            64
        } else {
            1usize << (4 + 8 * extra)
        };
        if length >= limit {
            continue;
        }
        let mut bytes = op.to_vec();
        if extra == 0 {
            bytes.push(u8::try_from(length).unwrap());
        } else {
            bytes.push((u8::try_from(extra).unwrap() << 6) | u8::try_from(length & 15).unwrap());
            for n in 0..extra {
                bytes.push(u8::try_from((length >> (4 + 8 * n)) & 255).unwrap());
            }
        }
        bytes.extend_from_slice(body);
        return bytes;
    }
    panic!("fixture package too long")
}

fn method(name: &[u8], args: u8, body: &[u8]) -> Vec<u8> {
    assert_eq!(name.len(), 4);
    package(&[0x14], &[name, &[args], body].concat())
}

fn region(space: u8) -> Vec<u8> {
    [b"\x5b\x80REG0".as_slice(), &[space, 0x0b, 0, 4, 0x0a, 8]].concat()
}

fn checked(bytes: &[u8]) -> Inspection {
    inspect(&[bytes]).unwrap()
}

#[test]
fn table_set_is_parsed_together_and_all_methods_are_inspected() {
    let data = include_bytes!("fixtures/gcp-acpi/tables.bin");
    let dsdt = &data[64 + 36..64 + 7661];
    let ssdt = &data[8016 + 36..8016 + 2525];
    let result = inspect(&[dsdt, ssdt]).unwrap();
    // Independently counted in the archived iasl disassemblies: 71+50, 10+1.
    assert_eq!(result.methods, 121);
    assert_eq!(result.regions, 11);
    assert_eq!(result.data.len(), 2);
    assert!(result.data.iter().all(|spans| !spans.is_empty()));
    assert!(
        inspect(&[ssdt]).is_err(),
        "unresolved cross-table calls must fail"
    );
}

#[test]
fn forbidden_operations_are_rejected_even_in_unreachable_branches() {
    for bad in [
        vec![0x5b, 0x1f],
        vec![0x5b, 0x20],
        vec![0x5b, 0x2a],
        vec![0x5b, 0x88],
        region(0),
        region(0x7e),
    ] {
        let branch = package(&[0xa0], &[&[0][..], &bad].concat());
        let body = [&[0xa4, 0][..], &branch].concat();
        assert!(inspect(&[&method(b"TEST", 0, &body)]).is_err());
    }
}

#[test]
fn every_unapproved_region_space_is_rejected() {
    for space in 0..=255 {
        assert_eq!(
            inspect(&[&region(space)]).is_ok(),
            matches!(space, 1 | 2),
            "space {space}"
        );
    }
}

#[test]
fn strings_and_buffer_bytes_are_not_treated_as_instructions() {
    let buffer = package(&[0x11], &[0x0a, 6, 0x5b, 0x20, 0x5b, 0x1f, 0x5b, 0x88]);
    let bytes = [b"\x08BUF0".as_slice(), &buffer, b"\x08STR0\x0dLoadTable\0"].concat();
    let result = checked(&bytes);
    assert!(
        result.data[0]
            .iter()
            .any(|span| bytes[span.clone()] == [0x5b, 0x20, 0x5b, 0x1f, 0x5b, 0x88])
    );
    let dangerous_size = package(&[0x11], &[0x5b, 0x20, 0, 0]);
    assert!(inspect(&[&[b"\x08BUF0".as_slice(), &dangerous_size].concat()]).is_err());
}

#[test]
fn method_invocation_operands_cannot_hide_forbidden_instructions() {
    let caller = method(b"CALL", 0, &[b"LATE".as_slice(), &[0x5b, 0x20]].concat());
    let definition = method(b"LATE", 1, &[0xa4, 0x68]);
    assert!(inspect(&[&caller, &definition]).is_err());
    let caller = method(b"CALL", 0, b"LATE\x01\xa4\x00");
    assert!(inspect(&[&caller, &definition]).is_ok());
    assert!(inspect(&[&caller]).is_err());
    assert!(inspect(&[&[definition, b"LATE\x01".to_vec()].concat()]).is_err());
}

#[test]
fn data_references_do_not_invoke_methods_or_consume_their_arguments() {
    let callee = method(b"CALL", 2, &[0xa4, 0]);
    let body = package(&[0x12], b"\x01CALL\x5b\x20");
    let table = [callee.as_slice(), b"\x08PKG0", &body].concat();
    assert!(inspect(&[&table]).is_err());
    let data = [
        b"\x08OBJ0\x01\x08PKG0".as_slice(),
        &package(&[0x12], b"\x01OBJ0"),
    ]
    .concat();
    assert!(inspect(&[&data]).is_ok());
}

#[test]
fn aliases_indirect_fields_and_namespace_retyping_fail_closed() {
    assert!(inspect(&[b"\x08DAT0\x00\x06DAT0ALS0"]).is_err());
    for op in [0x86, 0x87] {
        assert!(inspect(&[&[0x5b, op, 1]]).is_err());
    }
    let duplicate = [
        method(b"TEST", 0, &[0xa4, 0]),
        method(b"TEST", 1, &[0xa4, 0]),
    ]
    .concat();
    assert!(inspect(&[&duplicate]).is_err());
    assert!(inspect(&[&method(b"_OSI", 1, &[0xa4, 0])]).is_err());
    assert!(
        inspect(&[&[method(b"TEST", 0, &[0xa4, 0]), b"\x08TEST\x00".to_vec()].concat()]).is_err()
    );
    assert!(inspect(&[&method(b"TEST", 0, b"\x9d\x00TEST")]).is_err());
}

#[test]
fn region_fields_allow_io_but_not_unknown_region_references() {
    let field = package(&[0x5b, 0x81], b"REG0\x01FLD0\x08");
    let bytes = [
        region(1),
        field.clone(),
        method(b"WRIT", 0, b"\x70\x01FLD0\xa4\x00"),
    ]
    .concat();
    assert!(inspect(&[&bytes]).is_ok());
    assert!(inspect(&[&field]).is_err());
    let connected = package(&[0x5b, 0x81], b"REG0\x01\x02");
    assert!(inspect(&[&[region(1), connected].concat()]).is_err());
}

#[test]
fn input_depth_term_and_namespace_bounds_are_enforced() {
    assert!(inspect(&[]).is_err());
    assert!(inspect(&[&[]]).is_err());
    assert!(inspect(&[&vec![0xa3; MAX_BYTES + 1]]).is_err());
    assert!(inspect(&[&vec![0xa3; MAX_TERMS + 1]]).is_err());
    let mut bytes = vec![0xa3];
    for _ in 0..=MAX_DEPTH {
        bytes = package(&[0xa0], &[&[1][..], &bytes].concat());
    }
    assert!(inspect(&[&bytes]).is_err());
    assert!(inspect(&vec![&[0xa3][..]; 65]).is_err());
    let alphabet = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let names = (0..MAX_NAMES)
        .flat_map(|index| {
            [
                0x08,
                b'A',
                alphabet[index / 1296 % 36],
                alphabet[index / 36 % 36],
                alphabet[index % 36],
                0,
            ]
        })
        .collect::<Vec<_>>();
    assert!(inspect(&[&names[..512 * 6]]).is_ok());
    assert!(
        inspect(&[&names])
            .err()
            .unwrap()
            .to_string()
            .contains("namespace exceeds work limit")
    );
}

#[test]
fn malformed_packages_names_flags_and_control_flow_fail_closed() {
    for input in [
        vec![0x10, 0],
        vec![0x10, 0x40],
        vec![0x10, 0x70, 0],
        b"\x08bad0\x00".to_vec(),
        b"\x08/\0\0".to_vec(),
        b"\x08^ABCD\0".to_vec(),
        vec![0xa4, 0],
        vec![0xa5],
        vec![0x9f],
        package(&[0xa1], &[0xa3]),
        b"\x08STR0\x0dno terminator".to_vec(),
        package(&[0x12], &[0, 1]),
        b"\x15METH\x08\x08".to_vec(),
    ] {
        assert!(inspect(&[&input]).is_err(), "{input:02x?}");
    }
}

#[test]
fn patch_spans_never_include_opcodes_lengths_names_or_strings() {
    let bytes = b"\x08NUM0\x0c\x12\x34\x56\x78\x08STR0\x0dhello\0";
    let result = checked(bytes);
    assert_eq!(result.data[0], vec![6..10]);
}

#[test]
fn external_declarations_cannot_supply_unverified_method_arity_or_regions() {
    assert!(inspect(&[b"\x15FAKE\x08\x00"]).is_err());
    assert!(inspect(&[b"\x15REG0\x0a\x00"]).is_err());
    let definition = method(b"REAL", 1, &[0xa4, 0x68]);
    let caller = method(b"CALL", 0, b"REAL\x01\xa4\x00");
    let external = b"\x15REAL\x08\x01";
    assert!(inspect(&[external, &caller, &definition]).is_ok());
    assert!(inspect(&[b"\x15REAL\x08\x02", &definition]).is_err());
}

#[test]
fn nested_names_and_parent_lookup_do_not_hide_capabilities() {
    let declaration = method(b"FUNC", 1, b"\xa4\x68");
    let caller = method(b"CALL", 0, b"FUNC\x01\xa4\x00");
    let child = package(&[0x5b, 0x82], &[b"CHLD".as_slice(), &caller].concat());
    let parent = package(
        &[0x5b, 0x82],
        &[b"PARN".as_slice(), &declaration, &child].concat(),
    );
    assert!(inspect(&[&parent]).is_ok());
    let bad = package(&[0x5b, 0x82], &[b"PARN".as_slice(), &region(0)].concat());
    assert!(inspect(&[&bad]).is_err());
}

#[test]
fn fields_in_method_bodies_and_expression_operands_are_checked() {
    assert!(inspect(&[&method(b"WRIT", 0, &region(0))]).is_err());
    for position in 0..3 {
        let mut args = vec![vec![1]; 3];
        args[position] = vec![0x5b, 0x20];
        let body = [&[0x9e][..], &args.concat(), &[0, 0xa4, 0]].concat();
        assert!(inspect(&[&method(b"TEST", 0, &body)]).is_err());
    }
}

#[test]
fn statements_cannot_be_reinterpreted_as_value_operands() {
    // Sleep is legal as a statement but cannot supply Return/BufferSize values.
    assert!(inspect(&[&method(b"WAIT", 0, b"\x5b\x22\x01\xa4\x00")]).is_ok());
    assert!(inspect(&[&method(b"WAIT", 0, b"\xa4\x5b\x22\x01")]).is_err());
    let buffer = package(&[0x11], b"\x5b\x22\x01\x5b\x20");
    assert!(inspect(&[&method(b"TEST", 0, &[&[0xa4][..], &buffer].concat())]).is_err());
}

#[test]
fn proposed_data_patch_spans_remain_data_after_arbitrary_byte_changes() {
    let data = include_bytes!("fixtures/gcp-acpi/tables.bin");
    let tables = [&data[100..7725], &data[8052..10541]];
    let inspected = inspect(&tables).unwrap();
    let mut changed = tables
        .iter()
        .map(|bytes| bytes.to_vec())
        .collect::<Vec<_>>();
    for (bytes, spans) in changed.iter_mut().zip(inspected.data) {
        for span in spans {
            bytes[span].fill(0x5b);
        }
    }
    assert!(inspect(&changed.iter().map(Vec::as_slice).collect::<Vec<_>>()).is_ok());
}

#[test]
fn deterministic_malformed_corpus_never_panics_or_uses_unbounded_work() {
    let mut state = 0x685a_9e72_30bc_918du64;
    for size in 0..128 {
        for _ in 0..64 {
            let bytes = (0..size)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state.to_le_bytes()[0]
                })
                .collect::<Vec<_>>();
            let _ = inspect(&[&bytes]);
            let _ = inspect(&[&method(b"FUZZ", 0, &bytes)]);
            let _ = inspect(&[&package(&[0xa0], &[&[1][..], &bytes].concat())]);
        }
    }
}

#[test]
fn arbitrary_truncations_and_byte_mutations_never_panic() {
    let seed = [
        region(1),
        package(&[0x5b, 0x81], b"REG0\x01FLD0\x08"),
        method(b"WRIT", 0, b"\x70\x01FLD0\xa4\x00"),
    ]
    .concat();
    for end in 0..seed.len() {
        let _ = inspect(&[&seed[..end]]);
    }
    for offset in 0..seed.len() {
        for value in [0, 0x10, 0x14, 0x5b, 0x80, 0xff] {
            let mut mutation = seed.clone();
            mutation[offset] = value;
            let _ = inspect(&[&mutation]);
        }
    }
}
