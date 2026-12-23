//! One error type, shaped like an OpenSearch error: an HTTP status, an
//! error type and a reason. Everything the store cannot answer becomes one
//! of these; nothing is ignored quietly.

use serde_json::{Value, json};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub status: u16,
    pub kind: String,
    pub reason: String,
    pub index: Option<String>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(status: u16, kind: &str, reason: impl Into<String>) -> Error {
        Error {
            status,
            kind: kind.into(),
            reason: reason.into(),
            index: None,
        }
    }

    pub fn illegal(reason: impl Into<String>) -> Error {
        Error::new(400, "illegal_argument_exception", reason)
    }

    pub fn parsing(reason: impl Into<String>) -> Error {
        Error::new(400, "parsing_exception", reason)
    }

    /// A feature OpenSearch has and hushwatch-index does not.
    pub fn unsupported(what: impl fmt::Display) -> Error {
        Error::new(
            400,
            "unsupported_operation_exception",
            format!("hushwatch-index does not support {what}"),
        )
    }

    pub fn index_not_found(name: &str) -> Error {
        let mut e = Error::new(
            404,
            "index_not_found_exception",
            format!("no such index [{name}]"),
        );
        e.index = Some(name.to_string());
        e
    }

    pub fn internal(reason: impl fmt::Display) -> Error {
        Error::new(500, "internal_server_error", reason.to_string())
    }

    /// The `error` object of a response.
    pub fn cause(&self) -> Value {
        let mut v = json!({"type": self.kind, "reason": self.reason});
        if let Some(i) = &self.index {
            v["index"] = json!(i);
            if self.kind == "index_not_found_exception" {
                v["resource.id"] = json!(i);
                v["resource.type"] = json!("index_or_alias");
            }
            v["index_uuid"] = json!("_na_");
        }
        v
    }

    /// The whole response body.
    pub fn body(&self) -> Value {
        let mut e = self.cause();
        e["root_cause"] = json!([self.cause()]);
        json!({"error": e, "status": self.status})
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.kind, self.status, self.reason)
    }
}

impl std::error::Error for Error {}

impl From<tantivy::TantivyError> for Error {
    fn from(e: tantivy::TantivyError) -> Error {
        Error::internal(format!("tantivy: {e}"))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        Error::internal(format!("io: {e}"))
    }
}
