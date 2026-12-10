use airgraph::*;
use std::ffi::CStr;
use std::ptr;

fn bytes(value: &[u8]) -> AgBytes {
    AgBytes {
        data: value.as_ptr(),
        len: value.len().try_into().unwrap(),
    }
}

fn options(path: &[u8], create: bool) -> AgNodeOptions {
    AgNodeOptions {
        state_path: bytes(path),
        bind: AgAddress::default(),
        seeds: ptr::null(),
        seed_count: 0,
        read_depth: 4,
        minimum_depth: 4,
        create: u8::from(create),
        ask_while_discovering: 1,
        withhold: 0,
        reserved: 0,
    }
}

fn error(handle: *const AgNode) -> Option<String> {
    let diagnostic = unsafe { ag_last_error(handle) };
    if diagnostic.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(diagnostic) }
                .to_str()
                .unwrap()
                .into(),
        )
    }
}

#[test]
fn command_rejections_keep_bundle_and_no_writer_causes() {
    // Disposable signed sample from airgraph-m1-fixture writer; the last
    // byte belongs to the final signature, not the CBOR structure.
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let mut bundle = unhex(
        "890c5820e0790b235c7b56b25947e600a71ecebd666164690931ee8c17f5e4de8d70092a005820909c03818a8f7dc99d888df77f6a7bd4b0f078066d5429f2db8857ac67cd78480281885820773ed1346620a7b60da79b1db5ecc875d9f0d30feb448d97e7aa368ddd6d920a5820e24587937915c8a126d58875630be5045a48b25a8885bd5eba7ebf916127a8cb5820656f065ee961448091dde1e13f1e7cec37bc3fa2db11ee5416ef7070ad69bfd10184025820773ed1346620a7b60da79b1db5ecc875d9f0d30feb448d97e7aa368ddd6d920a582084b720bc146e67dba68d33c2b301432c9f877ca7fa2b5e5c45fb715ab7ae261b5840b47c4ffd6e197a43bd964585cf1498d03059219f38c9b6110b8bcdc4b6243849f251e026cb5655591b38dde834057c31c504232cef3333826bd4b747c66dd80550d887ac37e8fe4a2b17771b1601ad3f5100821a0003cec55820985647cc3174f542baed663cc2399279b81747392177901dafeef092edd9d00a5820223d453ec2691cc3958da7604ad39ea1523197af69142940bc6a67d3210c74261a6b177c8e58404dc2b77fbdd44ec59edd7051a2919b77bea3ee42a7136d9e3bb014f3d31e17bcd76854f15d714a6e23629aee159919b2df1f41fa7608041df6c6c0301df4ec00",
    );
    let fingerprint = unhex("0d4978ed641e66559fa6b6af56ccb3353894c97acd3f9656c4b1774159a7e665");
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("node");
    let mut node = ptr::null_mut();
    unsafe {
        assert_eq!(
            ag_node_open(&options(path.to_str().unwrap().as_bytes(), true), &mut node),
            AG_OK
        );
        assert_eq!(
            ag_publish(node, bytes(&[0; 32]), bytes(b"fixture")),
            AG_INVALID_INPUT
        );
        assert!(error(node).unwrap().contains("no writer is configured"));
        assert_eq!(
            publish_keyed(node, [0; 32], 7, b"fixture".to_vec()),
            Err(AG_INVALID_INPUT)
        );
        assert!(error(node).unwrap().starts_with("publish_keyed:"));
        assert!(error(node).unwrap().contains("no writer is configured"));
        assert_eq!(
            ag_import_bundle(node, bytes(&[0]), bytes(&fingerprint)),
            AG_INVALID_INPUT
        );
        assert_eq!(
            error(node).unwrap(),
            "ag_import_bundle: knowledge bundle rejected: Wire"
        );
        assert_eq!(
            ag_import_bundle(node, bytes(&bundle), bytes(&[0; 32])),
            AG_INVALID_INPUT
        );
        assert_eq!(
            error(node).unwrap(),
            "ag_import_bundle: knowledge bundle rejected: Fingerprint"
        );
        let valid = bundle.clone();
        *bundle.last_mut().unwrap() ^= 1;
        assert_eq!(
            ag_import_bundle(node, bytes(&bundle), bytes(&fingerprint)),
            AG_INVALID_INPUT
        );
        assert_eq!(
            error(node).unwrap(),
            "ag_import_bundle: knowledge bundle rejected: Signature"
        );
        assert_eq!(
            ag_import_bundle(node, bytes(&valid), bytes(&fingerprint)),
            AG_OK
        );
        let mut row = AgConversation::default();
        let mut count = 0;
        assert_eq!(ag_list_conversations(node, &mut row, 1, &mut count), AG_OK);
        assert_eq!(count, 1);
        assert_eq!(row.has_writer, 0);
        assert_eq!(row.local_author, [0; 32]);
        assert_eq!(
            ag_publish(node, bytes(&row.conv_id), bytes(b"fixture")),
            AG_INVALID_INPUT
        );
        assert!(
            error(node)
                .unwrap()
                .contains("requires a local writer author")
        );
        let mut event = ptr::null();
        assert_eq!(ag_poll_event(node, 0, &mut event), AG_OK);
        assert_eq!((*event).kind, AG_IMPORTED);
        assert_eq!((*event).conv_id, row.conv_id);
        ag_event_free(event);
        assert_eq!(
            ag_import_bundle(node, bytes(&valid), bytes(&fingerprint)),
            AG_OK
        );
        assert_eq!(ag_poll_event(node, 0, &mut event), AG_NO_EVENT);
        ag_node_free(node);
    }
}

#[test]
fn diagnostics_are_isolated_by_handle_and_thread_and_clear_on_success() {
    let root = tempfile::tempdir().unwrap();
    let first_path = root.path().join("first");
    let second_path = root.path().join("second");
    let mut first = ptr::null_mut();
    let mut second = ptr::null_mut();
    unsafe {
        assert_eq!(
            ag_node_open(
                &options(first_path.to_str().unwrap().as_bytes(), true),
                &mut first
            ),
            AG_OK
        );
        assert_eq!(
            ag_node_open(
                &options(second_path.to_str().unwrap().as_bytes(), true),
                &mut second
            ),
            AG_OK
        );
        assert_eq!(ag_node_start(ptr::null_mut()), AG_INVALID_INPUT);
        let thread = error(ptr::null()).unwrap();
        assert!(thread.contains("ag_node_start: node handle"));
        assert_eq!(ag_set_airplane(first, 2), AG_INVALID_INPUT);
        let saved_ptr = ag_last_error(first);
        assert!(!saved_ptr.is_null());
        assert_eq!(error(first).unwrap(), "ag_set_airplane: on must be 0 or 1");
        assert!(error(second).is_none());
        let mut event = ptr::dangling();
        assert_eq!(ag_poll_event(second, 0, &mut event), AG_NO_EVENT);
        assert!(event.is_null());
        assert_eq!(error(second).unwrap(), "ag_poll_event: no event available");
        assert_eq!(ag_last_error(first), saved_ptr);
        assert_eq!(error(ptr::null()).unwrap(), thread);
        std::thread::spawn(|| {
            assert!(error(ptr::null()).is_none());
            assert_eq!(ag_node_stop(ptr::null_mut()), AG_INVALID_INPUT);
            assert!(error(ptr::null()).unwrap().contains("ag_node_stop"));
        })
        .join()
        .unwrap();
        assert_eq!(error(ptr::null()).unwrap(), thread);
        let mut status = AgNodeStatus {
            held_boxes: u64::MAX,
            ..AgNodeStatus::default()
        };
        assert_eq!(
            ag_node_status(ptr::null_mut(), &mut status),
            AG_INVALID_INPUT
        );
        assert_eq!(status.held_boxes, u64::MAX);
        assert_eq!(ag_node_status(first, &mut status), AG_OK);
        assert!(error(first).is_none());
        assert!(error(second).is_some());
        ag_node_free(second);
        ag_event_free(ptr::null());
        let missing = root.path().join("missing");
        assert_eq!(
            ag_node_open(
                &options(missing.to_str().unwrap().as_bytes(), false),
                &mut second
            ),
            AG_STORE_ERROR
        );
        assert!(second.is_null());
        let store = error(ptr::null()).unwrap();
        assert!(store.starts_with("ag_node_open: store Io at "), "{store}");
        assert!(
            store.contains("NotFound") && store.contains("OS code"),
            "{store}"
        );
        ag_node_free(first);
        assert_eq!(
            ag_node_open(
                &options(first_path.to_str().unwrap().as_bytes(), false),
                &mut first
            ),
            AG_OK
        );
        assert!(error(ptr::null()).is_none());
        ag_node_free(first);
    }
}

#[test]
fn null_length_flag_and_utf8_validation() {
    let mut node = ptr::null_mut();
    let mut event = ptr::null();
    let mut raw = options(&[0xff], true);
    unsafe {
        assert_eq!(ag_node_open(ptr::null(), &mut node), AG_INVALID_INPUT);
        assert_eq!(ag_node_open(&raw, &mut node), AG_INVALID_INPUT);
        assert!(node.is_null());
        raw.state_path = bytes(b"unused");
        raw.withhold = 2;
        assert_eq!(ag_node_open(&raw, &mut node), AG_INVALID_INPUT);
        raw.withhold = 1;
        raw.seed_count = 1;
        assert_eq!(ag_node_open(&raw, &mut node), AG_INVALID_INPUT);
        assert_eq!(ag_node_start(node), AG_INVALID_INPUT);
        assert_eq!(ag_poll_event(node, 0, &mut event), AG_INVALID_INPUT);
        assert!(event.is_null());
        ag_event_free(event);
        ag_node_free(node);
    }
}

#[test]
fn external_shapes_own_state_and_event_across_reopen() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("nœud");
    let mut path_bytes = path.to_str().unwrap().as_bytes().to_vec();
    let mut node = ptr::null_mut();
    let mut event = ptr::null();
    let mut status = AgNodeStatus::default();
    unsafe {
        assert_eq!(ag_node_open(&options(&path_bytes, true), &mut node), AG_OK);
        path_bytes.fill(0);
        assert_eq!(ag_node_status(node, &mut status), AG_OK);
        assert_eq!(status.online, 0);
        assert_eq!(ag_node_status(node, ptr::null_mut()), AG_INVALID_INPUT);
        assert_eq!(ag_node_start(node), AG_OK);
        assert_eq!(ag_node_status(node, &mut status), AG_OK);
        assert_eq!(status.online, 1);
        assert_eq!(ag_set_airplane(node, 2), AG_INVALID_INPUT);
        assert_eq!(ag_set_airplane(node, 1), AG_OK);
        assert_eq!(ag_ack_entry(node, bytes(&[0; 31])), AG_INVALID_INPUT);
        assert_eq!(ag_ack_entry(node, bytes(&[0; 32])), AG_OK);
        assert_eq!(
            ag_publish(
                node,
                bytes(&[0; 32]),
                AgBytes {
                    data: ptr::null(),
                    len: 1
                }
            ),
            AG_INVALID_INPUT
        );
        assert_eq!(
            ag_publish(node, bytes(&[0; 32]), bytes(b"no writer")),
            AG_INVALID_INPUT
        );
        let mut count = u64::MAX;
        assert_eq!(
            ag_list_conversations(node, ptr::null_mut(), 0, &mut count),
            AG_OK
        );
        assert_eq!(count, 0);
        assert_eq!(
            ag_list_conversations(node, ptr::null_mut(), 1, &mut count),
            AG_INVALID_INPUT
        );
        assert_eq!(
            ag_import_bundle(node, bytes(&[0]), bytes(&[0; 32])),
            AG_INVALID_INPUT
        );
        assert_eq!(ag_poll_event(node, 0, &mut event), AG_OK);
        assert_eq!((*event).kind, AG_OFFLINE);
        assert_eq!((*event).airplane, 1);
        assert_eq!(ag_node_stop(node), AG_OK);
        ag_node_free(node);
        assert_eq!((*event).kind, AG_OFFLINE);
        ag_event_free(event);
        assert_eq!(
            ag_node_open(
                &options(path.to_str().unwrap().as_bytes(), false),
                &mut node
            ),
            AG_OK
        );
        assert_eq!(ag_node_status(node, &mut status), AG_OK);
        assert_eq!((status.online, status.airplane), (0, 1));
        assert_eq!(ag_poll_event(node, 0, &mut event), AG_NO_EVENT);
        assert!(event.is_null());
        ag_node_free(node);
    }
}
