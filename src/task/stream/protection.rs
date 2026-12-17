//! Convert validated engine events to a fresh, whitelisted Chat-shaped carrier.
use super::{Bytes, EVENT_LIMIT, OUTPUT_LIMIT, Value, invalid};
use crate::{
    binding::Acquired,
    session::{
        output::model::Record,
        output::{Completion, FinishReason, Usage, stream::Encoder},
    },
};
use serde_json::json;
use std::{collections::VecDeque, io};

pub(super) struct Sealing {
    model: String,
    id: Option<String>,
    created: i64,
    input: Option<u64>,
    reason: Option<FinishReason>,
    usage: Option<Usage>,
    encoder: Option<Encoder>,
    binding: Acquired,
    queue: VecDeque<Bytes>,
    sent: usize,
}

impl Sealing {
    pub fn new(model: &str, binding: &Acquired, record: &Record) -> Self {
        let created = time::OffsetDateTime::now_utc().unix_timestamp();
        Self {
            model: model.into(),
            created,
            id: None,
            input: None,
            reason: None,
            usage: None,
            encoder: Some(record.encoder(&binding.key, created)),
            binding: binding.clone(),
            queue: VecDeque::new(),
            sent: 0,
        }
    }

    pub fn live(&self) -> bool {
        self.binding.check_live().is_ok()
    }

    pub fn finished(&self) -> bool {
        self.encoder.is_none()
    }

    pub fn pending(&self) -> bool {
        !self.queue.is_empty()
    }

    pub fn pop(&mut self) -> Option<Bytes> {
        self.queue.pop_front()
    }

    fn emit(&mut self, data: &str) -> io::Result<()> {
        let bytes = format!("data: {data}\n\n");
        if bytes.len() > EVENT_LIMIT || bytes.len() > OUTPUT_LIMIT - self.sent {
            return Err(invalid());
        }
        self.sent += bytes.len();
        self.queue.push_back(bytes.into());
        Ok(())
    }

    fn carrier(&mut self, record: &str, reason: Option<&str>) -> io::Result<()> {
        let id = self
            .id
            .get_or_insert_with(|| format!("chatcmpl-{}", &record[..44]));
        let data = json!({"id":id,"model":self.model,"created":self.created,"object":"chat.completion.chunk","choices":[{"index":0,"finish_reason":reason,"delta":{"content":record}}]});
        self.emit(&data.to_string())
    }

    pub fn accept(&mut self, event: &[u8]) -> io::Result<()> {
        let data = std::str::from_utf8(event)
            .map_err(|_| invalid())?
            .lines()
            .find_map(|line| {
                line.strip_prefix("data:")
                    .map(|s| s.trim_start_matches(' '))
            });
        let Some(data) = data else {
            return Ok(());
        };
        if data == "[DONE]" {
            return Ok(());
        }
        let v: Value = serde_json::from_str(data).map_err(|_| invalid())?;
        if let Some(u) = v.get("usage").filter(|u| !u.is_null()) {
            let n = u["prompt_tokens"].as_u64().ok_or_else(invalid)?;
            if self.input.is_some_and(|i| i != n) {
                return Err(invalid());
            }
            self.input = Some(n);
        }
        let Some(c) = v["choices"].get(0) else {
            self.usage = Some(Usage::parse(&v["usage"]).map_err(|_| invalid())?);
            return Ok(());
        };
        let delta = &c["delta"];
        if [
            "tool_calls",
            "function_call",
            "refusal",
            "reasoning",
            "reasoning_content",
        ]
        .iter()
        .any(|k| !delta[*k].is_null())
        {
            return Err(invalid());
        }
        if let Some(mut text) = delta["content"].as_str().filter(|s| !s.is_empty()) {
            loop {
                let n = text.floor_char_boundary(text.len().min(24 * 1024));
                let record = self
                    .encoder
                    .as_mut()
                    .ok_or_else(invalid)?
                    .encrypt_chunk(&text[..n], self.input)
                    .map_err(|_| invalid())?;
                self.carrier(&record, None)?;
                text = &text[n..];
                if text.is_empty() {
                    break;
                }
            }
        }
        if let Some(reason) = c["finish_reason"].as_str() {
            self.reason = Some(match reason {
                "length" => FinishReason::TokenLimit,
                "stop" => FinishReason::Stop,
                _ => return Err(invalid()),
            });
        }
        Ok(())
    }

    pub fn finish(&mut self) -> io::Result<()> {
        let c = Completion {
            finish: self.reason.ok_or_else(invalid)?,
            usage: self.usage,
        };
        let record = self
            .encoder
            .take()
            .ok_or_else(invalid)?
            .finish(c)
            .map_err(|_| invalid())?;
        self.carrier(&record, Some(c.reason()))?;
        if let Some(u) = c.usage {
            let v = json!({"id":self.id,"object":"chat.completion.chunk","created":self.created,"model":self.model,"choices":[],"usage":u.chat().map_err(|_|invalid())?});
            self.emit(&v.to_string())?;
        }
        self.emit("[DONE]")
    }
}
