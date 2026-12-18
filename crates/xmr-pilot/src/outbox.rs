//! The one writer of stdout (`APP` section 4): the hello line first, then
//! replies and notices as they come, and the state at most four times a
//! second.
//!
//! Every thread that changes the model only marks the state as changed; the
//! writer takes a fresh snapshot when it may next emit one, so a burst of
//! changes (a stack start, a round of observer replies) becomes one event
//! with the latest state instead of a queue of stale ones.
//!
//! Notices and error replies are scrubbed where they are made
//! (`protocol::notice`, `protocol::reply_err`). The `children` event is
//! written only when the set of process groups changes (`APP` section 2).

use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::protocol::{self, Level};

/// The shortest time between two state events: at most four a second.
pub const STATE_INTERVAL: Duration = Duration::from_millis(250);

enum Msg {
    Line(String),
    StateChanged,
    Children(Vec<i32>),
    Flush(mpsc::Sender<()>),
}

/// A handle for sending lines; cheap to clone.
#[derive(Clone)]
pub struct Outbox {
    tx: mpsc::Sender<Msg>,
}

impl Outbox {
    /// Start the writer on `out`. It writes the hello line at once. `state`
    /// builds the current state when an event is due; `broken` is called
    /// once if a write fails (the backend has gone: shut down as on end of
    /// input).
    pub fn start(
        out: Box<dyn Write + Send>,
        state: impl Fn() -> Value + Send + 'static,
        broken: impl Fn() + Send + 'static,
    ) -> (Outbox, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("stdout".into())
            .spawn(move || writer(out, rx, state, broken))
            .expect("the stdout writer thread starts");
        (Outbox { tx }, handle)
    }

    pub fn line(&self, v: &Value) {
        let _ = self.tx.send(Msg::Line(v.to_string()));
    }

    /// A notice; its text is scrubbed.
    pub fn notice(&self, level: Level, text: &str) {
        self.line(&protocol::notice(level, text));
    }

    /// The reply to command `id`; an error is scrubbed.
    pub fn reply(&self, id: &str, outcome: Result<Value, String>) {
        self.line(&protocol::reply(id, outcome));
    }

    /// The current long-running child process groups. A `children` event
    /// is written when the set differs from the last one written (at first,
    /// the empty set).
    pub fn children(&self, pgids: &[i32]) {
        let _ = self.tx.send(Msg::Children(protocol::child_groups(pgids)));
    }

    /// The state changed; an event follows within [`STATE_INTERVAL`].
    pub fn state_changed(&self) {
        let _ = self.tx.send(Msg::StateChanged);
    }

    /// Wait (at most `limit`) until everything sent so far is written,
    /// including a pending state event.
    pub fn flush(&self, limit: Duration) {
        let (ack, done) = mpsc::channel();
        if self.tx.send(Msg::Flush(ack)).is_ok() {
            let _ = done.recv_timeout(limit);
        }
    }
}

/// stdout, and whether it still works.
struct Sink<B: Fn()> {
    out: Box<dyn Write + Send>,
    ok: bool,
    broken: B,
    /// When the next state event may be written.
    next_state: Instant,
}

impl<B: Fn()> Sink<B> {
    fn line(&mut self, line: &str) {
        if self.ok && writeln!(self.out, "{line}").and_then(|_| self.out.flush()).is_err() {
            self.ok = false;
            (self.broken)();
        }
    }

    /// Write the current state, waiting first if the last event was less
    /// than [`STATE_INTERVAL`] ago.
    fn state(&mut self, state: &dyn Fn() -> Value) {
        let now = Instant::now();
        if self.next_state > now {
            thread::sleep(self.next_state - now);
        }
        self.line(&protocol::state_event(state()).to_string());
        self.next_state = Instant::now() + STATE_INTERVAL;
    }
}

fn writer(out: Box<dyn Write + Send>, rx: mpsc::Receiver<Msg>, state: impl Fn() -> Value, broken: impl Fn()) {
    let mut sink = Sink { out, ok: true, broken, next_state: Instant::now() };
    sink.line(&protocol::hello_line());
    let mut dirty = false;
    let mut children: Vec<i32> = Vec::new();
    loop {
        let msg = if dirty {
            rx.recv_timeout(sink.next_state.saturating_duration_since(Instant::now()))
        } else {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };
        match msg {
            Ok(Msg::Line(l)) => sink.line(&l),
            Ok(Msg::StateChanged) => dirty = true,
            Ok(Msg::Children(groups)) => {
                if groups != children {
                    sink.line(&protocol::children(&groups).to_string());
                    children = groups;
                }
            }
            Ok(Msg::Flush(ack)) => {
                if dirty {
                    sink.state(&state);
                    dirty = false;
                }
                let _ = ack.send(());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if dirty {
                    sink.state(&state);
                }
                return;
            }
        }
        if dirty && Instant::now() >= sink.next_state {
            sink.state(&state);
            dirty = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    /// Records each line with the time it was written.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<(Instant, String)>>>, Arc<Mutex<Vec<u8>>>);

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut pending = self.1.lock().unwrap();
            pending.extend_from_slice(buf);
            while let Some(i) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                self.0.lock().unwrap().push((Instant::now(), String::from_utf8_lossy(&line).trim_end().to_string()));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn hello_first_then_throttled_latest_state() {
        let rec = Recorder::default();
        let counter = Arc::new(AtomicU64::new(0));
        let c = counter.clone();
        let (out, handle) = Outbox::start(Box::new(rec.clone()), move || json!({"n": c.load(Ordering::SeqCst)}), || {});
        // 300 changes over about 1.2 s, with a reply in the middle.
        let started = Instant::now();
        for i in 1..=300u64 {
            counter.store(i, Ordering::SeqCst);
            out.state_changed();
            if i == 150 {
                out.line(&json!({"id": "x", "ok": true, "result": {}}));
            }
            thread::sleep(Duration::from_millis(4));
        }
        // fix-pilot (P02's flake): a 4 ms sleep takes longer on a loaded
        // machine, so the bounds follow the time the changes really took:
        // at most one event per interval (plus the first and the flushed
        // last), and at least one per two intervals.
        let took = started.elapsed();
        out.flush(Duration::from_secs(2));
        drop(out);
        handle.join().unwrap();
        let lines = rec.0.lock().unwrap().clone();
        assert_eq!(lines[0].1, r#"{"event":"hello","protocol":2,"version":"0.2.1","fake":false}"#);
        let states: Vec<&(Instant, String)> = lines.iter().filter(|(_, l)| l.contains("\"event\":\"state\"")).collect();
        let intervals = (took.as_millis() / STATE_INTERVAL.as_millis()) as usize;
        assert!(
            states.len() >= (intervals / 2).max(2) && states.len() <= intervals + 2,
            "{} state events for {took:?} of changes",
            states.len()
        );
        for w in states.windows(2) {
            assert!(w[1].0 - w[0].0 >= STATE_INTERVAL - Duration::from_millis(2), "{:?}", w[1].0 - w[0].0);
        }
        // The last event carries the latest state, not a stale one.
        assert!(states.last().unwrap().1.contains("\"n\":300"), "{}", states.last().unwrap().1);
        // The reply was not held back by the throttle.
        assert!(lines.iter().any(|(_, l)| l.contains("\"id\":\"x\"")));
    }

    #[test]
    fn children_only_on_change_and_scrubbed_text() {
        let rec = Recorder::default();
        let (out, handle) = Outbox::start(Box::new(rec.clone()), || json!({}), || {});
        out.children(&[]);
        out.children(&[456, 123]);
        out.children(&[123, 456, 456]);
        out.children(&[123]);
        out.children(&[]);
        out.notice(Level::Error, "failed: /private/var/folders/x/T/a.json");
        out.reply("r1", Err("cannot open /Users/someone/data/x: denied".into()));
        out.reply("r2", Ok(json!({"address": "kept as is"})));
        out.flush(Duration::from_secs(2));
        drop(out);
        handle.join().unwrap();
        let lines: Vec<String> = rec.0.lock().unwrap().iter().map(|(_, l)| l.clone()).collect();
        assert_eq!(
            &lines[1..4],
            &[
                r#"{"event":"children","pgids":[123,456]}"#.to_string(),
                r#"{"event":"children","pgids":[123]}"#.to_string(),
                r#"{"event":"children","pgids":[]}"#.to_string(),
            ]
        );
        assert_eq!(lines[4], r#"{"event":"notice","level":"error","text":"failed: <path>"}"#);
        assert_eq!(lines[5], r#"{"error":"cannot open <path>: denied","id":"r1","ok":false}"#);
        // A result is the command's answer, never scrubbed or logged here.
        assert_eq!(lines[6], r#"{"id":"r2","ok":true,"result":{"address":"kept as is"}}"#);
    }

    #[test]
    fn a_broken_stdout_is_reported_once() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "gone"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let calls = Arc::new(AtomicU64::new(0));
        let c = calls.clone();
        let (out, handle) = Outbox::start(Box::new(Broken), || json!({}), move || {
            c.fetch_add(1, Ordering::SeqCst);
        });
        out.line(&json!({"a": 1}));
        out.notice(Level::Info, "x");
        out.flush(Duration::from_secs(1));
        drop(out);
        handle.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
