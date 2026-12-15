//! Expected bytes generated independently by `tests/model_records.py`.
use super::*;
use crate::{
    model::ModelFile,
    session::output::{Completion, FinishReason, OutputPart},
};

const KEY: [u8; 32] = [2; 32];
const INPUT: ResponseContext = ResponseContext([3; 32]);
const RECEIPT: &str = "MQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fTBb6JbvWIIPD7nfwJ0uY_vvXXL-wTNFqsD_rT1lMCtaZ6txncJmmuZIQDRGxrr_n3pf39bZiB4wUwzPAywBx0CaslBc27WOswvey5uRryB8nPkGdVzuXRtQV_7faGxBeN5crRKs7Lo4AQQSl4vrJ_f-Jq1Srng9zac7Vl0SAjajJ10E1sEOkmTWmnv9sWKcZMqw_WyYATsPxxQnP8QYwEGdE8O7miOhDD9-TjUay17fI";
const ANSWER: &str = "EiAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_TgtSR0s4yIA8CIYzjwrIQLq_kZgnVrX-29SrvetX5Seh1lxd__eSOcoyNm9HxsIvOB0PN8vkP-Ti_9Lu92OCgf5DdccUUFig8luqr-ekQlU4vmd9ei_wwo9Ih5iE-4U-C1NhHQ";
const TEXT: &str = "I0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fAAAAAAAAACoAAAAAAAAAAADWkKfP8BCA8NuQMaHnHT_xelWlnALHRuUoC1AIxGm8zTcoKSPX-sCW35l9Z-wocOFN6klwgg";
const END: &str = "JGBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5_AAAAAAAAACoAAAAAAAAAAADWkKfP8BCA8NuQMaHnHT_xelWlnALHRuUoC1AIxGm8zf8hiX9uUi--9llxwLz1T-7Mh_5E-s14HP086rHxA5faZu1pgOi7zOvw49_74Tw";

fn headers(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER, HeaderValue::from_str(value).unwrap());
    headers
}

fn flip(record: &str, position: usize) -> String {
    let mut bytes = URL_SAFE_NO_PAD.decode(record).unwrap();
    bytes[position] ^= 1;
    URL_SAFE_NO_PAD.encode(bytes)
}

#[test]
fn independent_vectors_cover_file_set_receipt_and_both_output_paths() {
    let files = [
        ModelFile {
            path: "model.safetensors".into(),
            size: 7,
            sha256: format!("{:x}", Sha256::digest(b"weights")),
        },
        ModelFile {
            path: "config.json".into(),
            size: 2,
            sha256: format!("{:x}", Sha256::digest(b"{}")),
        },
    ];
    let id = Identity::measure("owner/model", &"a".repeat(40), &files, |path| {
        Ok(if path == "config.json" {
            &b"{}"[..]
        } else {
            &b"weights"[..]
        })
    })
    .unwrap();
    assert_eq!(
        id.digest(),
        "sha256:a667280c8e1f2d80f17c152c7d360bacf8dc29662980fa201f007a1ccd03d2ed"
    );
    let record = Record::open(&KEY, INPUT, &headers(RECEIPT)).unwrap();
    assert_eq!(record.identity(), &id);
    assert_eq!(
        record.decrypt_result(&KEY, ANSWER).unwrap().text().unwrap(),
        "hello"
    );
    let mut decoder = record.decoder(&KEY);
    assert_eq!(decoder.decrypt_chunk(TEXT).unwrap(), "hello");
    assert_eq!(decoder.finish(END).unwrap().reason(), "stop");
    assert!(record.decoder(&KEY).finish(END).is_err());
    assert!(
        stream::Decoder::new(&KEY, INPUT)
            .decrypt_chunk(TEXT)
            .is_err()
    );
    assert!(super::super::decrypt_result(&KEY, INPUT, ANSWER).is_err());
}

#[test]
fn header_is_single_canonical_and_authenticated_for_this_input_only() {
    let mut duplicate = headers(RECEIPT);
    duplicate.append(HEADER, HeaderValue::from_static(RECEIPT));
    for bad in [
        HeaderMap::new(),
        duplicate,
        headers(""),
        headers(&format!("{RECEIPT}=")),
        headers(&"a".repeat(MAX_HEADER + 1)),
        headers(&flip(RECEIPT, 0)),
    ] {
        assert!(opaque(&bad).is_err());
        assert!(Record::open(&KEY, INPUT, &bad).is_err());
    }
    assert!(Record::open(&KEY, ResponseContext([4; 32]), &headers(RECEIPT)).is_err());
    assert!(Record::open(&[4; 32], INPUT, &headers(RECEIPT)).is_err());
    for position in [1, 32, 33, 64] {
        let bad = headers(&flip(RECEIPT, position));
        assert!(opaque(&bad).is_ok()); // framing is not authentication
        assert!(Record::open(&KEY, INPUT, &bad).is_err());
    }
}

#[test]
fn records_bind_even_when_the_model_key_and_input_are_identical() {
    let a = Record::open(&KEY, INPUT, &headers(RECEIPT)).unwrap();
    let b = Record::seal(&KEY, INPUT, a.identity()).unwrap();
    let opened = Record::open(&KEY, INPUT, &headers(b.header().to_str().unwrap())).unwrap();
    assert_eq!(a.identity(), opened.identity());
    assert_ne!(a.header(), b.header());
    assert!(opened.decrypt_result(&KEY, ANSWER).is_err());
    assert!(opened.decoder(&KEY).decrypt_chunk(TEXT).is_err());
    let answer = GenerateResult::new(
        vec![OutputPart::Text { text: "ok".into() }],
        FinishReason::Stop,
        None,
        42,
    )
    .unwrap();
    let wire = b.encrypt_result(&KEY, &answer).unwrap();
    assert_eq!(
        opened.decrypt_result(&KEY, &wire).unwrap().text().unwrap(),
        "ok"
    );
    assert!(a.decrypt_result(&KEY, &wire).is_err());
    let done = Completion {
        finish: FinishReason::Stop,
        usage: None,
    };
    let mut enc = b.encoder(&KEY, 42);
    let mut dec = opened.decoder(&KEY);
    for text in ["one", "two"] {
        let event = enc.encrypt_chunk(text, None).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(&event).unwrap();
        assert_eq!(&raw[50..82], b.hash.as_slice());
        assert_eq!(dec.decrypt_chunk(&event).unwrap(), text);
    }
    let end = enc.finish(done).unwrap();
    assert_eq!(
        &URL_SAFE_NO_PAD.decode(&end).unwrap()[50..82],
        b.hash.as_slice()
    );
    assert!(dec.finish(&end).is_ok());
    let empty = b.encoder(&KEY, 42).finish(done).unwrap();
    assert!(opened.decoder(&KEY).finish(&empty).is_ok());
    assert!(a.decoder(&KEY).finish(&empty).is_err());
    for position in [0, 33, 49, 50, 81, 82] {
        let mut reader = a.decoder(&KEY);
        assert!(reader.decrypt_chunk(&flip(TEXT, position)).is_err());
        assert!(reader.decrypt_chunk(TEXT).is_err());
        let mut reader = a.decoder(&KEY);
        reader.decrypt_chunk(TEXT).unwrap();
        assert!(reader.finish(&flip(END, position)).is_err());
    }
}
