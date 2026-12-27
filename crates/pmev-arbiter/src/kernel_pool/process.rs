//! A child process that speaks one JSON line per request, with every wait bounded.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Requests stay below the pipe buffer (64 KiB on both platforms). Only one is in flight and
/// the child is idle when it is sent, so writing it cannot block on a hung child.
pub const MAX_REQUEST_LINE: usize = 32 * 1024;
/// Responses list used axioms and declarations; a legitimate one is a few KiB.
pub const MAX_RESPONSE_LINE: usize = 4 * 1024 * 1024;
const STDERR_TAIL: usize = 4096;
const POLL: Duration = Duration::from_millis(100);

/// Why a child can no longer be used. Every fault costs the process: after one of these the
/// request/response pairing is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    Timeout,
    Memory { used: u64, limit: u64 },
    Exited(String),
    Protocol(String),
    Io(String),
    Stopped,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("timed out"),
            Self::Memory { used, limit } => {
                write!(f, "used {used} bytes of memory, limit {limit}")
            }
            Self::Exited(why) => write!(f, "process exited: {why}"),
            Self::Protocol(why) => write!(f, "protocol violation: {why}"),
            Self::Io(why) => write!(f, "I/O error: {why}"),
            Self::Stopped => f.write_str("shutting down"),
        }
    }
}

/// A command without the parent's environment, so that neither LEAN_PATH nor a secret can
/// reach the child.
pub fn clean_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    // Windows programs fail to initialise without it.
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

enum Event {
    Line(Vec<u8>),
    TooLong,
    Closed,
}

/// Limits that apply while waiting on a child.
#[derive(Clone, Copy)]
pub struct Watch<'a> {
    pub stop: &'a AtomicBool,
    pub memory_limit: u64,
}

pub struct LineProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    events: Receiver<Event>,
    stderr: Arc<Mutex<Vec<u8>>>,
    system: System,
    pid: Pid,
    /// Untrusted proofs this process was given, for engines that limit them.
    pub proofs: u32,
    /// Resident memory sampled right after the process finished loading its base.
    baseline_memory: u64,
}

impl LineProcess {
    /// `command` must come from [`clean_command`], or the child inherits the environment.
    pub fn spawn(mut command: Command) -> Result<Self, Fault> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command
            .spawn()
            .map_err(|err| Fault::Io(format!("cannot start process: {err}")))?;
        let pid = Pid::from_u32(child.id());
        let stdin = child.stdin.take();
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Fault::Io("child has no output pipes".into()));
        };
        let (sender, events) = sync_channel(4);
        let tail = Arc::new(Mutex::new(Vec::new()));
        let mut process = Self {
            child,
            stdin,
            events,
            stderr: Arc::clone(&tail),
            system: System::new(),
            pid,
            proofs: 0,
            baseline_memory: 0,
        };
        // Dropping `process` on failure kills the child, which ends the other thread.
        spawn_named("pmev-kernel-out", move || read_lines(stdout, &sender))
            .and_then(|()| spawn_named("pmev-kernel-err", move || drain(stderr, &tail)))
            .map_err(|err| Fault::Io(format!("cannot start reader thread: {err}")))?;
        process.memory();
        Ok(process)
    }

    /// Sends one line and returns the next one. Anything the child said unasked is a fault,
    /// because it would otherwise be taken for the answer.
    pub fn exchange(
        &mut self,
        request: &str,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<Vec<u8>, Fault> {
        if request.len() >= MAX_REQUEST_LINE || request.contains('\n') {
            return Err(Fault::Protocol("request line is too long".into()));
        }
        match self.events.try_recv() {
            Err(TryRecvError::Empty) => {}
            Ok(Event::Closed) | Err(TryRecvError::Disconnected) => return Err(self.exited()),
            Ok(_) => return Err(Fault::Protocol("unsolicited output".into())),
        }
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(Fault::Io("stdin is closed".into()));
        };
        let line = format!("{request}\n");
        if stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
            .is_err()
        {
            return Err(self.exited());
        }
        self.next_line(timeout, watch)
    }

    pub fn next_line(&mut self, timeout: Duration, watch: Watch<'_>) -> Result<Vec<u8>, Fault> {
        match self.next_event(timeout, watch)? {
            Event::Line(line) => Ok(line),
            Event::TooLong => Err(Fault::Protocol("response line is too long".into())),
            Event::Closed => Err(self.exited()),
        }
    }

    /// For one-shot children: closes stdin, then waits for end of output and a normal exit.
    pub fn finish(&mut self, timeout: Duration, watch: Watch<'_>) -> Result<ExitStatus, Fault> {
        self.stdin = None;
        match self.next_event(timeout, watch)? {
            Event::Closed => {}
            _ => return Err(Fault::Protocol("unexpected extra output".into())),
        }
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if Instant::now() >= deadline => return Err(Fault::Timeout),
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(err) => return Err(Fault::Io(err.to_string())),
            }
        }
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    fn next_event(&mut self, timeout: Duration, watch: Watch<'_>) -> Result<Event, Fault> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left.min(POLL)) {
                Ok(event) => return Ok(event),
                Err(RecvTimeoutError::Disconnected) => return Ok(Event::Closed),
                Err(RecvTimeoutError::Timeout) => {}
            }
            if watch.stop.load(Ordering::Relaxed) {
                return Err(Fault::Stopped);
            }
            if Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            self.check_memory(watch.memory_limit)?;
        }
    }

    pub fn check_memory(&mut self, limit: u64) -> Result<(), Fault> {
        let _ = self.sample_memory_within(limit)?;
        Ok(())
    }

    pub fn sample_memory_within(&mut self, limit: u64) -> Result<u64, Fault> {
        let used = self.memory();
        if used > limit {
            return Err(Fault::Memory { used, limit });
        }
        Ok(used)
    }

    pub fn set_baseline_memory(&mut self, bytes: u64) {
        self.baseline_memory = bytes;
    }

    pub fn baseline_memory(&self) -> u64 {
        self.baseline_memory
    }

    /// Resident bytes; on Windows the private commit if that is larger, since the working set
    /// can be trimmed.
    pub fn memory(&mut self) -> u64 {
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[self.pid]),
            true,
            ProcessRefreshKind::nothing().with_memory(),
        );
        self.system.process(self.pid).map_or(0, |process| {
            if cfg!(windows) {
                process.memory().max(process.virtual_memory())
            } else {
                process.memory()
            }
        })
    }

    fn exited(&mut self) -> Fault {
        // Output is closed; give the process a moment to report its status.
        let deadline = Instant::now() + Duration::from_secs(1);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break status.to_string(),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                _ => break "status unknown".into(),
            }
        };
        let tail = self
            .stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let tail = String::from_utf8_lossy(&tail);
        let tail = tail.trim();
        if tail.is_empty() {
            Fault::Exited(status)
        } else {
            Fault::Exited(format!("{status}: {tail}"))
        }
    }
}

impl Drop for LineProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_named(name: &str, body: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    thread::Builder::new()
        .name(name.into())
        .stack_size(256 * 1024)
        .spawn(body)
        .map(drop)
}

fn read_lines(stdout: impl Read, sender: &SyncSender<Event>) {
    let mut reader = BufReader::new(stdout);
    loop {
        let mut line = Vec::new();
        let limit = MAX_RESPONSE_LINE as u64 + 1;
        let event = match reader.by_ref().take(limit).read_until(b'\n', &mut line) {
            Ok(_) if line.last() == Some(&b'\n') => {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                Event::Line(line)
            }
            // Output that ends without a newline was cut off, so it is not an answer.
            Ok(_) if line.len() <= MAX_RESPONSE_LINE => Event::Closed,
            Ok(_) => Event::TooLong,
            Err(_) => Event::Closed,
        };
        let last = !matches!(event, Event::Line(_));
        if sender.send(event).is_err() || last {
            return;
        }
    }
}

/// Keeps the pipe empty and remembers only the end of what was written.
fn drain(mut stderr: impl Read, tail: &Mutex<Vec<u8>>) {
    let mut chunk = [0u8; 4096];
    while let Ok(read) = stderr.read(&mut chunk) {
        if read == 0 {
            return;
        }
        let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
        tail.extend_from_slice(&chunk[..read]);
        let excess = tail.len().saturating_sub(STDERR_TAIL);
        tail.drain(..excess);
    }
}
