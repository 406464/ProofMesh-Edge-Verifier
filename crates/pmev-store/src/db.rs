//! Opening, migrations, the writer thread and the reader pool.
use crate::{
    error::{Result, StoreError},
    job_repo::{MAX_JOB_LIMIT_MS, MIN_JOB_LIMIT_MS},
    payload::{create_private_dir, PayloadStore},
};
use pmev_contract::pm_v1::MAX_ATTEMPTS_LIMIT;
use rusqlite::{config::DbConfig, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{sync_channel, Receiver, SyncSender},
        Arc, Condvar, Mutex, PoisonError,
    },
    thread::JoinHandle,
    time::Duration,
};

const DB_FILE: &str = "pmev.sqlite3";
const LOCK_FILE: &str = "writer.lock";
/// "PMEV", so a foreign database is never migrated by accident.
const APPLICATION_ID: i64 = 0x504d_4556;
/// `MIGRATIONS[n]` upgrades `user_version` n to n + 1.
const MIGRATIONS: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("002_pending_verifications.sql"),
    include_str!("003_timeout_fairness.sql"),
];
const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);
const WRITE_QUEUE: usize = 8_192;
const MAX_BATCH: usize = 512;
/// Lease numbers reserved per durable write of the watermark.
const LEASE_BLOCK: u64 = 65_536;

#[derive(Debug, Clone)]
pub struct StoreOptions {
    pub reader_connections: usize,
    /// `enqueue` fails with `CapacityExceeded` beyond this many unfinished jobs.
    pub max_unsettled_jobs: u64,
    /// How long a worker may not reclaim a job it let expire before the start, and a
    /// trusted one a job it faulted on.
    pub retry_backoff_ms: u64,
    /// How long no worker of a member may reclaim a job on which one of them reported a
    /// fault or went silent, unless it was a trusted one.
    pub member_backoff_ms: u64,
    /// How long a formal job is retried, counted from its enqueueing, but at least one
    /// hour from its first start. A job nobody ever started has no limit. One hour to
    /// 30 days.
    pub job_limit_ms: u64,
    /// After how many `postpone` calls in a row a job is isolated.
    pub max_transient_failures: u32,
    /// How often the center tries to check one certificate.
    pub max_central_attempts: u32,
    /// Longest time a lease may be renewed without being started.
    pub max_unstarted_ms: u64,
    /// A started lease ends at most this long after the timeout of its job. Leaves
    /// room for exporting and uploading the certificate.
    pub run_grace_ms: u64,
    /// How many explicit wall-clock `Timeout` reports from trusted center workers conclude
    /// a job immediately instead of repeating full timeout cycles.
    pub max_trusted_timeout_attempts: u32,
    /// How many distinct untrusted members reporting explicit `Timeout` escalate a formal
    /// job to `trusted_only` (preserving D33/D35) or conclude a draft job.
    pub max_untrusted_timeout_attempts: u32,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            reader_connections: 8,
            max_unsettled_jobs: 200_000,
            retry_backoff_ms: 30_000,
            member_backoff_ms: 600_000,
            job_limit_ms: 86_400_000,
            max_transient_failures: 20,
            max_central_attempts: 5,
            max_unstarted_ms: 600_000,
            run_grace_ms: 600_000,
            max_trusted_timeout_attempts: 1,
            max_untrusted_timeout_attempts: 2,
        }
    }
}

/// Handle to the store. Clones share the writer and the readers. The writer stops
/// and releases the directory when the last clone is dropped.
#[derive(Clone)]
pub struct Store {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    readers: ReaderPool,
    pub payloads: PayloadStore,
    writer: Writer,
    damaged: AtomicBool,
}

/// State owned by the writer thread.
pub(crate) struct WriterCtx {
    next_lease_seq: u64,
    lease_seq_reserved: u64,
    pub unsettled: u64,
    pub max_unsettled: u64,
    pub retry_backoff_ms: u64,
    pub member_backoff_ms: u64,
    pub max_central_attempts: u32,
    pub max_unstarted_ms: u64,
    pub run_grace_ms: u64,
    pub job_limit_ms: u64,
    pub max_transient_failures: u32,
    pub max_trusted_timeout_attempts: u32,
    pub max_untrusted_timeout_attempts: u32,
}

impl WriterCtx {
    /// Numbers are never reused, not even when the claiming transaction fails.
    pub fn take_lease_seq(&mut self) -> Result<u64> {
        if self.next_lease_seq >= self.lease_seq_reserved {
            return Err(StoreError::DatabaseCorrupt(
                "lease numbers exhausted".into(),
            ));
        }
        let seq = self.next_lease_seq;
        self.next_lease_seq += 1;
        Ok(seq)
    }
}

impl Store {
    /// Open or create the store in `dir`. Fails closed on a foreign, damaged or
    /// newer database and when another process has the directory open.
    pub fn open(dir: &Path, options: StoreOptions) -> Result<Self> {
        if !(MIN_JOB_LIMIT_MS..=MAX_JOB_LIMIT_MS).contains(&options.job_limit_ms) {
            return Err(StoreError::Invalid("job_limit_ms"));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&options.max_trusted_timeout_attempts) {
            return Err(StoreError::Invalid("max_trusted_timeout_attempts"));
        }
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&options.max_untrusted_timeout_attempts) {
            return Err(StoreError::Invalid("max_untrusted_timeout_attempts"));
        }
        create_private_dir(dir)?;
        let lock = lock_directory(&dir.join(LOCK_FILE))?;
        let db_path = dir.join(DB_FILE);
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        check_identity(&conn)?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        if mode != "wal" {
            return Err(StoreError::Sqlite(format!("WAL is unavailable ({mode})")));
        }
        configure(&conn)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "journal_size_limit", 64 * 1024 * 1024)?;
        migrate(&mut conn)?;

        let reserved: i64 = conn.query_row(
            "SELECT value FROM meta WHERE key = 'lease_seq_reserved'",
            [],
            |row| row.get(0),
        )?;
        let reserved = u64::try_from(reserved)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| StoreError::DatabaseCorrupt("invalid lease watermark".into()))?;
        let unsettled: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM jobs
                      WHERE state IN ('queued', 'awaiting_quorum') AND canary_kind IS NULL)
                  + (SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                      WHERE l.released_at_ms IS NULL AND j.canary_kind IS NULL)",
            [],
            |row| row.get(0),
        )?;
        let ctx = WriterCtx {
            next_lease_seq: reserved,
            lease_seq_reserved: reserved,
            unsettled: unsettled.unsigned_abs(),
            max_unsettled: options.max_unsettled_jobs,
            retry_backoff_ms: options.retry_backoff_ms,
            member_backoff_ms: options.member_backoff_ms,
            max_central_attempts: options.max_central_attempts,
            job_limit_ms: options.job_limit_ms,
            max_transient_failures: options.max_transient_failures,
            max_unstarted_ms: options.max_unstarted_ms,
            run_grace_ms: options.run_grace_ms,
            max_trusted_timeout_attempts: options.max_trusted_timeout_attempts,
            max_untrusted_timeout_attempts: options.max_untrusted_timeout_attempts,
        };

        let payloads = PayloadStore::open(dir)?;
        let readers = ReaderPool::open(&db_path, options.reader_connections.clamp(1, 64))?;
        let writer = Writer::spawn(conn, lock, ctx)?;
        Ok(Self {
            inner: Arc::new(Inner {
                readers,
                payloads,
                writer,
                damaged: AtomicBool::new(false),
            }),
        })
    }

    /// Run SQLite's full consistency check. Slow on a large database.
    pub fn integrity_check(&self) -> Result<()> {
        self.read(|conn| {
            let report: String =
                conn.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
            if report != "ok" {
                return Err(StoreError::DatabaseCorrupt(report));
            }
            let orphan = conn
                .query_row("PRAGMA foreign_key_check", [], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?;
            match orphan {
                Some(table) => Err(StoreError::DatabaseCorrupt(format!(
                    "orphan row in {table}"
                ))),
                None => Ok(()),
            }
        })
    }

    /// Run `f` against one consistent snapshot.
    pub(crate) fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.unless_damaged(|| self.inner.readers.with(f))
    }

    /// Run `f` on the writer thread in its own savepoint and wait for the commit.
    pub(crate) fn write<T, F>(&self, durability: Durability, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send + 'static,
    {
        self.unless_damaged(|| self.inner.writer.submit(durability, f))
    }

    /// Whether SQLite found the database damaged since it was opened. All calls fail with
    /// `DatabaseCorrupt` then, so no part of the server goes on with half of the truth.
    pub fn is_damaged(&self) -> bool {
        self.inner.damaged.load(Ordering::Acquire)
    }

    fn unless_damaged<T>(&self, call: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.is_damaged() {
            return Err(StoreError::DatabaseCorrupt("found damaged earlier".into()));
        }
        let result = call();
        if matches!(result, Err(StoreError::DatabaseCorrupt(_))) {
            self.inner.damaged.store(true, Ordering::Release);
        }
        result
    }
}

/// Hold an exclusive SQLite lock on a side file. The operating system drops it with
/// the process, so a crash leaves nothing to clean up.
fn lock_directory(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::ZERO)?;
    match conn.execute_batch("PRAGMA journal_mode = MEMORY; BEGIN EXCLUSIVE") {
        Ok(()) => Ok(conn),
        Err(err) => match StoreError::from(err) {
            StoreError::Busy => Err(StoreError::AlreadyOpen),
            other => Err(other),
        },
    }
}

fn pragma_i64(conn: &Connection, name: &str) -> Result<i64> {
    Ok(conn.pragma_query_value(None, name, |row| row.get(0))?)
}

fn check_identity(conn: &Connection) -> Result<()> {
    let version = pragma_i64(conn, "user_version")?;
    let supported = MIGRATIONS.len() as i64;
    if version > supported {
        return Err(StoreError::SchemaTooNew {
            found: version,
            supported,
        });
    }
    let tables: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))?;
    let ours = pragma_i64(conn, "application_id")? == APPLICATION_ID;
    if version < 0 || (tables > 0 && !ours) || (version == 0) != (tables == 0) {
        return Err(StoreError::DatabaseCorrupt(
            "not a pmev-store database".into(),
        ));
    }
    Ok(())
}

pub(crate) fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "mmap_size", 268_435_456_i64)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // Otherwise every new binding of a dispatch query compiles it again, because the
    // planner peeks at the values when it considers a partial index.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG, true)?;
    conn.set_prepared_statement_cache_capacity(128);
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<()> {
    let version = usize::try_from(pragma_i64(conn, "user_version")?).unwrap_or(0);
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(version) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", index as i64 + 1)?;
        tx.commit()?;
    }
    Ok(())
}

// ------------------------------------------------------------------ readers

struct ReaderPool {
    idle: Mutex<Vec<Connection>>,
    returned: Condvar,
}

struct Checkout<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.lock().push(conn);
            self.pool.returned.notify_one();
        }
    }
}

impl ReaderPool {
    fn open(path: &Path, count: usize) -> Result<Self> {
        let connect = || -> Result<Connection> {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure(&conn)?;
            Ok(conn)
        };
        Ok(Self {
            idle: Mutex::new((0..count).map(|_| connect()).collect::<Result<_>>()?),
            returned: Condvar::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Connection>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut idle = self.lock();
        let conn = loop {
            match idle.pop() {
                Some(conn) => break conn,
                None => {
                    idle = self
                        .returned
                        .wait(idle)
                        .unwrap_or_else(PoisonError::into_inner)
                }
            }
        };
        drop(idle);
        let checkout = Checkout {
            pool: self,
            conn: Some(conn),
        };
        match &checkout.conn {
            Some(conn) => {
                let snapshot = conn.unchecked_transaction()?;
                f(&snapshot)
            }
            None => Err(StoreError::Closed),
        }
    }
}

// ------------------------------------------------------------------- writer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    /// Survives a process crash; a power loss may undo the latest commits.
    Normal,
    /// Synced to disk before the call returns.
    Full,
}

trait WriteOp: Send {
    fn durability(&self) -> Durability;
    /// Returns whether the changes should be kept.
    fn run(&mut self, conn: &Connection, ctx: &mut WriterCtx) -> bool;
    fn finish(self: Box<Self>, commit: Result<()>);
}

struct Op<T, F> {
    durability: Durability,
    action: Option<F>,
    outcome: Option<Result<T>>,
    reply: SyncSender<Result<T>>,
}

impl<T, F> WriteOp for Op<T, F>
where
    T: Send,
    F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send,
{
    fn durability(&self) -> Durability {
        self.durability
    }

    fn run(&mut self, conn: &Connection, ctx: &mut WriterCtx) -> bool {
        // A panic, possibly in a caller's closure, must not take the writer down.
        let outcome = self
            .action
            .take()
            .and_then(|action| catch_unwind(AssertUnwindSafe(|| action(conn, ctx))).ok());
        let keep = matches!(outcome, Some(Ok(_)));
        self.outcome = outcome;
        keep
    }

    fn finish(self: Box<Self>, commit: Result<()>) {
        let result = match (commit, self.outcome) {
            // The operation failed on its own and changed nothing.
            (_, Some(Err(err))) => Err(err),
            (Err(err), _) => Err(err),
            (Ok(()), Some(Ok(value))) => Ok(value),
            (Ok(()), None) => Err(StoreError::Panicked),
        };
        let _ = self.reply.send(result);
    }
}

struct Writer {
    queue: Option<SyncSender<Box<dyn WriteOp>>>,
    thread: Option<JoinHandle<()>>,
}

impl Writer {
    fn spawn(conn: Connection, lock: Connection, ctx: WriterCtx) -> Result<Self> {
        let (queue, incoming) = sync_channel(WRITE_QUEUE);
        let thread = std::thread::Builder::new()
            .name("pmev-store-writer".into())
            .spawn(move || {
                // Declared first, so the directory is released last.
                let _lock = lock;
                WriterLoop {
                    conn,
                    ctx,
                    synced: Durability::Full,
                }
                .run(&incoming);
            })?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
        })
    }

    fn submit<T, F>(&self, durability: Durability, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &mut WriterCtx) -> Result<T> + Send + 'static,
    {
        let (reply, answer) = sync_channel(1);
        let queue = self.queue.as_ref().ok_or(StoreError::Closed)?;
        queue
            .send(Box::new(Op {
                durability,
                action: Some(action),
                outcome: None,
                reply,
            }))
            .map_err(|_| StoreError::Closed)?;
        answer.recv().map_err(|_| StoreError::Closed)?
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        drop(self.queue.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct WriterLoop {
    conn: Connection,
    ctx: WriterCtx,
    synced: Durability,
}

impl WriterLoop {
    fn run(mut self, incoming: &Receiver<Box<dyn WriteOp>>) {
        while let Ok(first) = incoming.recv() {
            let mut batch = vec![first];
            while batch.len() < MAX_BATCH {
                match incoming.try_recv() {
                    Ok(op) => batch.push(op),
                    Err(_) => break,
                }
            }
            let unsettled = self.ctx.unsettled;
            let commit = self.commit(&mut batch);
            if commit.is_err() {
                self.ctx.unsettled = unsettled;
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
            }
            for op in batch {
                op.finish(commit.clone());
            }
        }
    }

    fn commit(&mut self, batch: &mut [Box<dyn WriteOp>]) -> Result<()> {
        self.reserve_lease_numbers(batch.len() as u64)?;
        let full = batch.iter().any(|op| op.durability() == Durability::Full);
        self.set_durability(if full {
            Durability::Full
        } else {
            Durability::Normal
        })?;
        self.exec("BEGIN IMMEDIATE")?;
        for op in batch {
            let unsettled = self.ctx.unsettled;
            self.exec("SAVEPOINT op")?;
            if !op.run(&self.conn, &mut self.ctx) {
                self.ctx.unsettled = unsettled;
                // Fails when SQLite already rolled back everything, for example on
                // a full disk. That fails the whole batch.
                self.exec("ROLLBACK TO op")?;
            }
            self.exec("RELEASE op")?;
        }
        self.exec("COMMIT")
    }

    fn exec(&self, sql: &str) -> Result<()> {
        self.conn.prepare_cached(sql)?.execute([])?;
        Ok(())
    }

    /// The setting cannot change inside a transaction.
    fn set_durability(&mut self, wanted: Durability) -> Result<()> {
        if self.synced != wanted {
            let value = match wanted {
                Durability::Normal => "NORMAL",
                Durability::Full => "FULL",
            };
            self.conn.pragma_update(None, "synchronous", value)?;
            self.synced = wanted;
        }
        Ok(())
    }

    /// Each operation takes at most one number. The watermark is synced before any
    /// number below it is used, so none repeats even after a power loss.
    fn reserve_lease_numbers(&mut self, count: u64) -> Result<()> {
        if self.ctx.lease_seq_reserved - self.ctx.next_lease_seq >= count {
            return Ok(());
        }
        let raised = self
            .ctx
            .lease_seq_reserved
            .checked_add(LEASE_BLOCK)
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| StoreError::DatabaseCorrupt("lease numbers exhausted".into()))?;
        self.set_durability(Durability::Full)?;
        self.conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'lease_seq_reserved'",
            [raised],
        )?;
        self.ctx.lease_seq_reserved = raised.unsigned_abs();
        Ok(())
    }
}
