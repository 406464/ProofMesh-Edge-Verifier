use rusqlite::ErrorCode;

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("invalid argument: {0}")]
    Invalid(&'static str),
    /// The request ID exists with another request, payload or lane.
    #[error("request_id already exists with different content")]
    RequestConflict,
    #[error("too many unsettled jobs")]
    CapacityExceeded,
    #[error("unknown job")]
    UnknownJob,
    #[error("unknown worker")]
    UnknownWorker,
    /// The worker ID is registered to another member.
    #[error("worker belongs to another member")]
    WorkerConflict,
    #[error("worker is quarantined")]
    WorkerQuarantined,
    #[error("stale lease: {0}")]
    StaleLease(&'static str),
    #[error("lease was not started")]
    NotStarted,
    #[error("lease already started")]
    AlreadyStarted,
    /// The job is finished and the submitted result is not the recorded one.
    #[error("job is already settled with a different result")]
    AlreadySettled,
    /// The verdict lacks the evidence its verification mode demands.
    #[error("verdict not permitted: {0}")]
    VerdictNotPermitted(&'static str),
    /// The quorum or DAG has another revision than expected, or no quorum was opened.
    #[error("state changed meanwhile")]
    RevisionConflict,
    #[error("database is busy")]
    Busy,
    /// A read snapshot exceeded its execution deadline and was interrupted to avoid
    /// pinning SQLite WAL frames on tmpfs.
    #[error("read query exceeded snapshot timeout")]
    ReadTimeout,
    #[error("store directory is in use by another process")]
    AlreadyOpen,
    #[error("database schema {found} is newer than supported version {supported}")]
    SchemaTooNew { found: i64, supported: i64 },
    /// The stored content of one job is missing or damaged. The store works otherwise.
    #[error("corrupt payload: {0}")]
    Corrupt(String),
    /// One row has an impossible value. Not a reason to end the job, nor to stop.
    #[error("invalid record: {0}")]
    BadRecord(String),
    /// The database itself is damaged. From then on every call returns this, see
    /// `Store::is_damaged`. Do not end jobs one by one.
    #[error("corrupt database: {0}")]
    DatabaseCorrupt(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("database error: {0}")]
    Sqlite(String),
    /// The operation panicked and was rolled back. The store still works.
    #[error("store operation panicked")]
    Panicked,
    #[error("store writer has stopped")]
    Closed,
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        match err.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            Some(ErrorCode::OperationInterrupted) => Self::ReadTimeout,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                Self::DatabaseCorrupt(err.to_string())
            }
            _ => Self::Sqlite(err.to_string()),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
