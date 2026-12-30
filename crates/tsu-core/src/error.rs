use thiserror::Error;

#[derive(Debug, Error)]
pub enum TsuError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Binary not found: {0}")]
    BinaryNotFound(String),

    #[error("Process '{binary}' failed with exit code {exit_code}: {stderr}")]
    ProcessFailed {
        binary: String,
        exit_code: i32,
        stderr: String,
    },

    #[error("Operation cancelled by user")]
    Cancelled,

    #[error("Path sandbox violation: {0}")]
    PathSandboxViolation(String),

    #[error("Project not found: {0}")]
    ProjectNotFound(String),

    #[error("Project already exists: {0}")]
    ProjectAlreadyExists(String),

    #[error("Integrity mismatch for '{file}': expected {expected}, got {actual}")]
    IntegrityMismatch {
        file: String,
        expected: String,
        actual: String,
    },

    #[error(
        "Metadata coverage incomplete: {} missing fs_config, {} missing file_contexts",
        missing_fs_config.len(),
        missing_file_contexts.len()
    )]
    MetadataCoverageIncomplete {
        missing_fs_config: Vec<String>,
        missing_file_contexts: Vec<String>,
    },

    #[error("External binary required: {0}")]
    ExternalBinaryRequired(String),

    #[error("Invalid image: {0}")]
    InvalidImage(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error(
        "NTFS case-sensitivity required for '{partition}' ({collision_count} collision group(s)): {reason}"
    )]
    CaseCollisionBlocked {
        partition: String,
        collision_count: usize,
        collisions: Vec<String>,
        reason: String,
    },

    #[error("Unsupported EROFS codec '{codec}' for base kernel: {reason}")]
    UnsupportedErofsCodec { codec: String, reason: String },
}

pub type TsuResult<T> = Result<T, TsuError>;
