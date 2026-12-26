use super::*;

#[test]
fn frame_resume_keeps_parent_prefix_and_returns_only_the_root() {
    let effect = |id| {
        Effect::CancelDeadline(DeadlineToken {
            scope: DeadlineScope::Node,
            id: DeadlineId(id),
        })
    };
    let mut frames = Vec::new();
    assert!(
        StepFrame::enter(&mut frames, Ok(StepDispatch::Continue(vec![effect(1)])))
            .unwrap()
            .is_none()
    );
    // An early child appends without acquiring an epilogue of its own.
    assert!(
        StepFrame::enter(&mut frames, Ok(StepDispatch::Early(vec![effect(2)])))
            .unwrap()
            .is_none()
    );
    assert!(
        StepFrame::enter(&mut frames, Ok(StepDispatch::Continue(vec![effect(3)])))
            .unwrap()
            .is_none()
    );
    let child = frames.pop().unwrap();
    assert!(StepFrame::resume(&mut frames, child.effects).is_none());
    let root = frames.pop().unwrap();
    let effects = StepFrame::resume(&mut frames, root.effects).unwrap();
    let ids: Vec<_> = effects
        .iter()
        .map(|effect| match effect {
            Effect::CancelDeadline(token) => token.id.0,
            _ => panic!("unexpected effect"),
        })
        .collect();
    assert_eq!(ids, [1, 2, 3]);
}

#[test]
fn dispatch_error_discards_every_suspended_prefix() {
    let mut frames = vec![
        StepFrame {
            effects: vec![Effect::CancelDeadline(DeadlineToken {
                scope: DeadlineScope::Node,
                id: DeadlineId(1),
            })],
        },
        StepFrame {
            effects: Vec::new(),
        },
    ];
    assert_eq!(
        StepFrame::enter(&mut frames, Err(StepError::InvalidInput)).unwrap_err(),
        StepError::InvalidInput
    );
    assert!(frames.is_empty());
}

#[test]
fn early_root_never_acquires_a_drain_frame() {
    let mut frames = Vec::new();
    assert!(
        StepFrame::enter(&mut frames, Ok(StepDispatch::Early(Vec::new())))
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert!(frames.is_empty());
}
