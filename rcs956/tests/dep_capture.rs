//! Replay of selected RC-S330/S host replies from addressed NFC-DEP exchanges.

use rcs956::reader::{DepActivation, DepMode, DepRate, Reader};
use reader_script::rcs956::{Script, ab_config_image, command, initialization, timeout};
use serde_json::Value;
use std::error::Error;

// Both data exchanges use the same D4 40 request and share the recorded
// passive activation response. Expected payloads come from the target's
// D4 94 / D4 8E submissions with the NAD removed. The script supplies
// setup, host framing, timing and cleanup.
const ADDRESSED_EXCHANGES: &str = include_str!("data/dep_addressed_vectors.json");

fn hex(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("odd number of hex digits".into());
    }
    pairs
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn exchanges(value: &Value) -> Result<Vec<[Vec<u8>; 2]>, Box<dyn Error>> {
    let rows: Vec<[String; 2]> = serde_json::from_value(value.clone())?;
    rows.iter()
        .map(|[args, reply]| Ok([hex(args)?, hex(reply)?]))
        .collect()
}

#[test]
fn addressed_exchange_replays_full_groups_and_a_status_only_final_reply()
-> Result<(), Box<dyn Error>> {
    let vectors: Value = serde_json::from_str(ADDRESSED_EXCHANGES)?;
    let activation = hex(vectors["activation_response"]
        .as_str()
        .ok_or("missing activation")?)?;
    let submissions = exchanges(&vectors["submissions"])?;
    let ([first, _], more) = submissions
        .split_first()
        .ok_or("missing first submission")?;
    let first_payload = first
        .strip_prefix(&[0x41, 0x31])
        .ok_or("missing first NAD")?;
    let mut request_prefix = first_payload.to_vec();
    for [args, _] in more {
        request_prefix.extend_from_slice(args.strip_prefix(&[0x41]).ok_or("missing MI")?);
    }

    let cases = vectors["cases"]
        .as_array()
        .ok_or("missing exchange cases")?;
    for case in cases {
        let name = case["name"].as_str().ok_or("missing case name")?;
        let exchange = exchanges(&case["exchange"])?;
        let [last_submission, _] = exchange.first().ok_or("missing last submission")?;
        let mut request = request_prefix.clone();
        request.extend_from_slice(
            last_submission
                .strip_prefix(&[0x01])
                .ok_or("unexpected MI")?,
        );
        assert_eq!(request.len(), 2047, "{name}");

        let configuration = ab_config_image();
        let mut steps = initialization(&configuration);
        steps.extend([
            command(0x12, &[0x1d], &[]),
            command(0x32, &[2, 0x0b, 0x0b, 0x0b], &[]),
            command(0x32, &[5, 0, 0, 0], &[]),
            command(0x56, &[0, 1, 1, 0, 0xff, 0xff, 0, 0], &activation),
        ]);
        steps.extend(
            submissions
                .iter()
                .chain(&exchange)
                .map(|[args, reply]| command(0x40, args, reply)),
        );
        steps.extend(initialization(&configuration));
        let (transport, journal) = Script::new(steps);
        let mut reader = Reader::new(transport);
        let mut link = reader.activate_dep(
            DepActivation {
                mode: DepMode::Passive,
                rate: DepRate::Kbps212,
                nfcid3: None,
                general_bytes: &[],
                node_address: Some(0x31),
            },
            timeout()?,
        )?;
        let expected = hex(case["target_payload"]
            .as_str()
            .ok_or("missing target payload")?)?;
        let reply = link.exchange(&request)?;
        assert_eq!(reply.node_address, Some(0x31), "{name}");
        assert_eq!(reply.payload, expected, "{name}");
        let marker = link.exchange(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66])?;
        assert_eq!(marker.node_address, Some(0x31), "{name}");
        assert_eq!(
            marker.payload,
            [0x99, 0x88, 0x77, 0x66, 0x55, 0x44],
            "{name}"
        );
        link.finish()?;
        assert_eq!(journal.borrow().remaining, 0, "{name}");
    }
    Ok(())
}
