//! Native Messaging bridge tests against a scripted daemon.

use std::path::PathBuf;

use oxi_browser_use::admission::{Admission, ExtensionId};
use oxi_browser_use::error::HostError;
use oxi_browser_use::native_bridge::{self, DaemonStart, write_to_extension};
use oxi_browser_use::paths::{HostPaths, ensure_private_dir};
use oxi_browser_use_transport::{
    NATIVE_FROM_EXTENSION_LIMIT, NATIVE_PART_BYTES, NATIVE_TO_EXTENSION_LIMIT, read_json_line,
    read_native_frame, write_json_line, write_native_frame,
};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

const ADMITTED: &str = "abcdefghijklmnopabcdefghijklmnop";
const STRANGER: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

fn scratch(name: &str) -> (PathBuf, HostPaths) {
    let root = std::env::temp_dir().join(format!("oxi-b{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let paths = HostPaths::under(&root);
    Admission::new([ExtensionId::parse(ADMITTED).expect("id")].into())
        .store(&paths.admission_file())
        .expect("store admission");
    (root, paths)
}

fn start(origin_id: &str, paths: &HostPaths) -> (DuplexStream, JoinHandle<Result<(), HostError>>) {
    let (browser, host) = duplex(256 * 1024);
    let (reader, writer) = tokio::io::split(host);
    let origin = format!("chrome-extension://{origin_id}/");
    let paths = paths.clone();
    let bridge = tokio::spawn(async move {
        native_bridge::run(&origin, &paths, DaemonStart::Never, reader, writer).await
    });
    (browser, bridge)
}

fn hello() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "hello", "protocol_version": 1, "extension_version": "0.1.0",
        "install_id": "i", "browser_channel": "chrome_beta", "profile_key": "p",
        "capabilities": [],
    }))
    .expect("encode")
}

#[tokio::test]
async fn stranger_is_rejected_before_anything_is_read_or_created() {
    let (root, paths) = scratch("adm");
    // An invalid configuration would be reported if it were read.
    std::fs::write(paths.config_file(), "not toml").expect("write");
    let (mut browser, bridge) = start(STRANGER, &paths);
    let error = bridge.await.expect("join").expect_err("rejected");
    assert!(error.to_string().contains("not admitted"), "{error}");
    assert!(!paths.runtime_dir.exists());
    assert!(!paths.state_dir.exists());
    // Nothing was written to the browser either.
    assert!(matches!(read_native_frame(&mut browser).await, Ok(None)));

    // A world-readable admission list is not trusted, even for an admitted extension.
    let mut permissions = std::fs::metadata(paths.admission_file())
        .expect("metadata")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
    std::fs::set_permissions(paths.admission_file(), permissions).expect("chmod");
    let (_browser, bridge) = start(ADMITTED, &paths);
    let error = bridge.await.expect("join").expect_err("rejected");
    assert!(error.to_string().contains("0600"), "{error}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn oversized_frame_is_drained_and_the_session_survives() {
    let (root, paths) = scratch("big");
    ensure_private_dir(&paths.runtime_dir).expect("runtime dir");
    let listener = UnixListener::bind(paths.daemon_socket()).expect("bind");
    let (mut browser, bridge) = start(ADMITTED, &paths);
    write_native_frame(&mut browser, &hello())
        .await
        .expect("hello");

    let (stream, _) = listener.accept().await.expect("accept");
    let mut daemon = BufReader::new(stream);
    let register: Value = read_json_line(&mut daemon, 64 * 1024)
        .await
        .expect("read")
        .expect("register");
    assert_eq!(register["type"], "register");
    assert_eq!(register["extension_id"], ADMITTED);
    assert_eq!(register["hello"]["profile_key"], "p");
    write_json_line(daemon.get_mut(), &json!({"type": "registered"}), 1024)
        .await
        .expect("registered");

    let size = NATIVE_FROM_EXTENSION_LIMIT + 1;
    let length = u32::try_from(size).expect("length").to_ne_bytes();
    browser.write_all(&length).await.expect("length");
    let block = vec![b' '; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let step = remaining.min(block.len());
        browser.write_all(&block[..step]).await.expect("body");
        remaining -= step;
    }
    let pong = br#"{"type":"pong","ts_ms":7}"#;
    write_native_frame(&mut browser, pong).await.expect("pong");

    let next = read_native_frame(&mut daemon)
        .await
        .expect("still framed")
        .expect("frame");
    assert_eq!(next, pong);
    let notice = read_native_frame(&mut browser)
        .await
        .expect("read")
        .expect("notice");
    let notice: Value = serde_json::from_slice(&notice).expect("JSON");
    assert_eq!(
        notice,
        json!({"type": "frame_rejected", "reason": "frame_too_large", "bytes": size})
    );

    // Closing the browser side ends the bridge normally.
    drop(browser);
    bridge.await.expect("join").expect("clean exit");
    let _ = std::fs::remove_dir_all(&root);
}

fn decode_base64(text: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = alphabet
            .iter()
            .position(|own| *own == byte)
            .expect("alphabet");
        bits = (bits << 6) | u32::try_from(value).expect("six bits");
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
        }
    }
    out
}

#[tokio::test]
async fn large_host_messages_are_split_below_the_browser_limit() {
    for (size, parts) in [
        (NATIVE_PART_BYTES, 1),
        (NATIVE_PART_BYTES + 1, 2),
        (3 * 1024 * 1024 + 5, 7),
    ] {
        let payload: Vec<u8> = (0..size).map(|i| b"0123456789abcdefg"[i % 17]).collect();
        let mut wire = Vec::new();
        write_to_extension(&mut wire, &payload)
            .await
            .expect("write");
        let mut reader = wire.as_slice();
        let mut frames = Vec::new();
        while let Some(frame) = read_native_frame(&mut reader).await.expect("frame") {
            assert!(frame.len() <= NATIVE_TO_EXTENSION_LIMIT);
            frames.push(frame);
        }
        assert_eq!(frames.len(), parts, "{size}");
        if parts == 1 {
            assert_eq!(frames[0], payload);
            continue;
        }
        let mut joined = Vec::new();
        let mut identifiers = std::collections::BTreeSet::new();
        for (index, frame) in frames.iter().enumerate() {
            let part: Value = serde_json::from_slice(frame).expect("JSON");
            assert_eq!(part["type"], "part");
            assert_eq!(part["index"], index);
            assert_eq!(part["total"], parts);
            identifiers.insert(part["id"].as_str().expect("id").to_owned());
            joined.extend(decode_base64(part["data"].as_str().expect("data")));
        }
        assert_eq!(identifiers.len(), 1);
        assert!(joined == payload);
    }
}
