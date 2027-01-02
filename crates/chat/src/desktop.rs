//! Opt-in local-first bridge. The participant remains the only publish owner.
use super::{BlockingNode, Chat, Id, Mode, Result, SendTarget, hex, history, local_time, render};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{self, Write};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Send {
    id: String,
    action: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    id: String,
    count: usize,
    actions: Vec<String>,
}

fn conversation(id: &str) -> Option<Id> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn valid_actions(actions: &[String]) -> bool {
    let mut seen = HashSet::new();
    actions
        .iter()
        .all(|a| history::valid_action(a) && seen.insert(a))
}

impl Chat {
    // A crash may leave both the synced JSONL entry and its pending key.
    // Check ownership before deleting anything or letting Start replay keys.
    pub(super) fn recover_publications(&mut self) -> io::Result<()> {
        let mut completed = Vec::new();
        let mut actions = HashSet::new();
        let mut keys = HashSet::new();
        for (id, row) in &self.conversations {
            for record in row.log.tail(usize::MAX) {
                let Some(p) = &record.publication else {
                    continue;
                };
                if !actions.insert(&p.action)
                    || !keys.insert(p.key)
                    || self.pending.rejected.contains_key(&p.action)
                {
                    return Err(io::Error::other("conflicting committed publication"));
                }
                if let Some(item) = self.pending.items.get(&p.key) {
                    if item.conversation != *id
                        || item.action.as_ref() != Some(&p.action)
                        || item.text != record.text
                    {
                        return Err(io::Error::other("pending key disagrees with history"));
                    }
                    completed.push(p.key);
                }
            }
        }
        for (key, item) in &self.pending.items {
            if item.action.as_ref().is_some_and(|a| actions.contains(a)) && !keys.contains(key) {
                return Err(io::Error::other("pending action disagrees with history"));
            }
        }
        if self
            .pending
            .rejected
            .values()
            .any(|r| r.key.is_some_and(|k| keys.contains(&k)))
        {
            return Err(io::Error::other("rejected key disagrees with history"));
        }
        self.pending
            .reconcile_committed(&self.history_directory, &keys, completed)
    }

    fn known_action(&self, action: &str) -> bool {
        self.pending.rejected.contains_key(action)
            || self.pending.action(action).is_some()
            || self
                .conversations
                .values()
                .any(|row| row.log.action(action).is_some())
    }

    fn disposition(&self, id: Id, action: &str) -> Value {
        if let Some(row) = self.conversations.get(&id)
            && let Some(record) = row.log.action(action)
        {
            let p = record.publication.as_ref().expect("indexed publication");
            return json!({"action":action, "state":"saved", "key":p.key.to_string(), "entry":record.entry_id});
        }
        if let Some((key, item)) = self.pending.action(action)
            && item.conversation == id
        {
            return json!({"action":action, "state":item.state, "key":key.to_string(), "entry":""});
        }
        if let Some(failure) = self.pending.rejected.get(action)
            && failure.conversation == id
        {
            return json!({"action":action, "state":"rejected",
                          "key":failure.key.map(|k| k.to_string()).unwrap_or_default(), "entry":""});
        }
        json!({"action":action, "state":"unknown", "key":"", "entry":""})
    }

    fn snapshot(&self, id: Id, count: usize, actions: &[String]) -> Value {
        let total = self
            .conversations
            .get(&id)
            .map_or(0, |row| row.log.tail(usize::MAX).len());
        let history: Vec<_> = self
            .conversations
            .get(&id)
            .into_iter()
            .flat_map(|row| row.log.tail(count))
            .map(|record| {
                let p = record.publication.as_ref();
                json!({"time":local_time::at(record.ts_unix), "direction":record.dir,
                       "text":record.text, "entry":record.entry_id,
                       "action":p.map_or("", |p| &p.action),
                       "key":p.map(|p| p.key.to_string()).unwrap_or_default()})
            })
            .collect();
        let pending: Vec<_> = self.pending.items.iter()
            .filter(|(_, item)| item.conversation == id)
            .map(|(key, item)| json!({"key":key.to_string(), "text":item.text,
                                      "action":item.action.as_deref().unwrap_or(""), "state":item.state}))
            .collect();
        let outcomes: Vec<_> = actions.iter().map(|a| self.disposition(id, a)).collect();
        json!({"id":hex(&id), "count":count, "total":total.to_string(), "history":history,
               "pendingCount":pending.len().to_string(), "pending":pending, "outcomes":outcomes})
    }

    fn desktop_send(
        &mut self,
        id: Id,
        send: Send,
        node: &mut BlockingNode,
        out: &mut impl Write,
    ) -> Result<()> {
        if self.known_action(&send.action) {
            render::error(
                out,
                Mode::Plain,
                "Desktop action already used; query its status.",
            )?;
            return Ok(());
        }
        if self
            .admit_send(SendTarget::Id(id), Mode::Plain, out, || {
                node.list_conversation_states()
            })?
            .is_some()
        {
            let key = self.pending.stage_action(
                &self.history_directory,
                id,
                send.text,
                Some(send.action.clone()),
            )?;
            self.submit_pending(node, key, Mode::Plain, out)?;
        } else {
            self.pending
                .reject(&self.history_directory, id, send.action.clone(), None)?;
        }
        let mut receipt = self.disposition(id, &send.action);
        receipt["id"] = Value::String(send.id);
        render::desktop(out, "desktop-send", &receipt)?;
        Ok(())
    }

    pub(super) fn desktop_command(
        &mut self,
        line: &str,
        node: &mut BlockingNode,
        out: &mut impl Write,
    ) -> Result<bool> {
        if let Some(payload) = line.strip_prefix("/desktop-send ") {
            if let Ok(send) = serde_json::from_str::<Send>(payload)
                && let Some(id) = conversation(&send.id)
                && history::valid_action(&send.action)
                && !send.text.trim().is_empty()
                && !send.text.contains(['\n', '\r', '\0'])
            {
                self.desktop_send(id, send, node, out)?;
            } else {
                render::error(out, Mode::Plain, "Invalid desktop submission.")?;
            }
        } else if let Some(payload) = line.strip_prefix("/desktop-snapshot ") {
            if let Ok(request) = serde_json::from_str::<Snapshot>(payload)
                && let Some(id) = conversation(&request.id)
                && valid_actions(&request.actions)
            {
                let body = self.snapshot(id, request.count, &request.actions);
                render::desktop(out, "desktop-snapshot", &body)?;
            } else {
                render::error(out, Mode::Plain, "Invalid desktop snapshot request.")?;
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CommandId, CommandRejection, ConversationCapability, ConversationState, FILE_NAME,
        NodeEvent, OwnedEvent,
    };
    use airgraph_core::stream::Position;
    use std::time::Instant;

    fn writer() -> ConversationState {
        ConversationState {
            conv_id: [1; 32],
            capability: ConversationCapability::Undesignated,
            peer_proven: false,
            peer_genesis: false,
            local_author: Some([2; 32]),
            contact_origin: None,
        }
    }

    #[test]
    fn desktop_commands_require_exact_ids_and_preserve_literal_text() {
        assert_eq!(conversation(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(conversation(&"AB".repeat(32)), None);
        assert_eq!(conversation("0101"), None);
        assert!(!valid_actions(&["a".repeat(32), "a".repeat(32)]));
        assert!(!valid_actions(&["g".repeat(32)]));
        let text = "  /quit \t\\ \"\u{2603}  ";
        let line = json!({"id":hex(&writer().conv_id), "action":"a".repeat(32), "text":text});
        let parsed: Send = serde_json::from_value(line).unwrap();
        assert_eq!(parsed.text, text);
        assert!(crate::input("/desktop-send {}").is_err());
        assert!(crate::input("/desktop-snapshot {}").is_err());
    }

    #[test]
    fn inconsistent_entry_cannot_retire_pending_on_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Chat::new(vec![writer()], dir.path().join(FILE_NAME));
        let mut chat = open().unwrap();
        let id = writer().conv_id;
        let action = "a".repeat(32);
        let text = "  /literal \t";
        let key = chat
            .pending
            .stage_action(
                &chat.history_directory,
                id,
                text.into(),
                Some(action.clone()),
            )
            .unwrap();
        let mut row = history::Record::new(0, history::Direction::Out, [4; 32], text.into());
        row.publication = Some(history::Publication { key, action });
        let mut body = serde_json::to_value(&row).unwrap();
        chat.conversations
            .get_mut(&id)
            .unwrap()
            .log
            .append(row)
            .unwrap();
        let log = chat.history_directory.join(format!("{}.jsonl", hex(&id)));
        let pending = chat.history_directory.join("pending.json");
        let original = std::fs::read(&pending).unwrap();
        drop(chat);
        for invalid in [
            json!(""),
            json!("abc"),
            json!("g".repeat(64)),
            json!("A".repeat(64)),
            json!(17),
        ] {
            body["entry_id"] = invalid;
            for ending in ["\n", ""] {
                let broken = format!("{body}{ending}");
                std::fs::write(&log, &broken).unwrap();
                assert!(open().is_err(), "accepted {}", body["entry_id"]);
                assert_eq!(std::fs::read(&pending).unwrap(), original);
                assert_eq!(std::fs::read_to_string(&log).unwrap(), broken);
            }
        }
        body["entry_id"] = json!(hex(&[4; 32]));
        std::fs::write(&log, body.to_string()).unwrap();
        let recovered = open().unwrap();
        assert!(recovered.pending.items.is_empty());
        assert_eq!(recovered.conversations[&id].log.tail(1)[0].text, text);
    }

    #[test]
    fn desktop_commit_supersedes_stale_pending_before_replay_and_outside_window() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Chat::new(vec![writer()], dir.path().join(FILE_NAME)).unwrap();
        let mut chat = open();
        let id = writer().conv_id;
        let actions = ["a".repeat(32), "b".repeat(32)];
        let keys = actions.each_ref().map(|a| {
            chat.pending
                .stage_action(&chat.history_directory, id, "same".into(), Some(a.clone()))
                .unwrap()
        });
        let path = chat.history_directory.join("pending.json");
        let stale = std::fs::read(&path).unwrap();
        for i in [1, 0, 0] {
            chat.publish_committed(
                id,
                keys[i],
                [i as u8; 32],
                Position {
                    epoch: 1,
                    counter: i as u64,
                },
                Mode::Plain,
                &mut Vec::new(),
            )
            .unwrap();
        }
        assert!(
            chat.publish_committed(
                id,
                keys[0],
                [8; 32],
                Position {
                    epoch: 1,
                    counter: 0
                },
                Mode::Plain,
                &mut Vec::new()
            )
            .is_err()
        );
        drop(chat);
        std::fs::write(path, stale).unwrap();
        let chat = open();
        assert!(chat.pending.items.is_empty());
        assert!(
            history::PendingSends::load(&chat.history_directory)
                .unwrap()
                .items
                .is_empty()
        );
        assert!(chat.known_action(&actions[0]));
        let hidden = chat.snapshot(id, 0, &actions);
        assert_eq!(hidden["history"], json!([]));
        assert_eq!(hidden["total"], "2");
        assert_eq!(hidden["pendingCount"], "0");
        assert_eq!(hidden["pending"], json!([]));
        let rows = chat.snapshot(id, 2, &actions);
        assert_eq!(rows["history"].as_array().unwrap().len(), 2);
        for i in 0..2 {
            assert_eq!(hidden["outcomes"][i]["state"], "saved");
            assert_eq!(hidden["outcomes"][i]["key"], keys[i].to_string());
            assert_eq!(rows["history"][i]["action"], actions[i]);
            assert_eq!(rows["history"][i]["entry"], hidden["outcomes"][i]["entry"]);
        }
        assert_eq!(
            chat.snapshot([9; 32], 0, &actions)["outcomes"][0]["state"],
            "unknown"
        );
    }

    #[test]
    fn desktop_failure_disposition_uses_command_and_conversation_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let open = || Chat::new(vec![writer()], dir.path().join(FILE_NAME)).unwrap();
        let mut chat = open();
        let id = writer().conv_id;
        let actions = ["a".repeat(32), "b".repeat(32)];
        let keys = actions.each_ref().map(|a| {
            chat.pending
                .stage_action(&chat.history_directory, id, "same".into(), Some(a.clone()))
                .unwrap()
        });
        for (i, key) in keys.iter().enumerate() {
            chat.pending.items.get_mut(key).unwrap().command = Some(CommandId(i as u64));
        }
        for (cmd, conv_id, rejection) in [
            (0, [9; 32], CommandRejection::TransactionExhausted),
            (2, id, CommandRejection::TransactionExhausted),
            (1, id, CommandRejection::TransactionExhausted),
            (0, id, CommandRejection::MissingAuthor),
        ] {
            chat.event(
                OwnedEvent {
                    command: Some(CommandId(cmd)),
                    event: NodeEvent::PublishRejected { conv_id, rejection },
                },
                Instant::now(),
                Mode::Plain,
                &mut Vec::new(),
                || panic!("unexpected refresh"),
            )
            .unwrap();
        }
        drop(chat);
        let mut reopened = open();
        let snapshot = reopened.snapshot(id, 0, &actions);
        assert_eq!(snapshot["pending"].as_array().unwrap().len(), 1);
        assert_eq!(snapshot["outcomes"][0]["state"], "held");
        assert_eq!(snapshot["outcomes"][1]["state"], "rejected");
        assert!(reopened.pending.items[&keys[0]].command.is_none());
        assert!(
            reopened
                .pending
                .stage_action(
                    &reopened.history_directory,
                    id,
                    "different".into(),
                    Some(actions[1].clone())
                )
                .is_err()
        );
    }
}
