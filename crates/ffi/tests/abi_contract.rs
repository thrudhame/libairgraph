use airgraph::*;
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
                AgBytes {
                    data: ptr::null(),
                    len: 1
                }
            ),
            AG_INVALID_INPUT
        );
        assert_eq!(ag_publish(node, bytes(b"no writer")), AG_INVALID_INPUT);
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
