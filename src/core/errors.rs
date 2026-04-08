use thiserror::Error;

#[derive(Debug, Error)]
pub enum SafeRunError {
    #[error("invalid command")]
    InvalidCommand,
}
