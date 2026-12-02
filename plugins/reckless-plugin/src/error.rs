use std::fmt::{self, Display};

use serde_json::{Map, Value, json};

use crate::structs::RecklessLogger;

/// Standard JSON-RPC 2.0 invalid params error code.
pub const ERR_INVALID_PARAMS: i32 = -32602;
/// CLN generic plugin error code for unexpected internal failures.
pub const ERR_INTERNAL: i32 = -3;

/// Reckless-specific JSON-RPC error codes (2100-2199).
pub const ERR_PLUGIN_NOT_FOUND: i32 = 2100;
pub const ERR_NOT_INSTALLED: i32 = 2101;
pub const ERR_ALREADY_INSTALLED: i32 = 2102;
pub const ERR_ALREADY_RUNNING: i32 = 2103;
pub const ERR_MISSING_OPTION: i32 = 2104;
pub const ERR_MISSING_BUILD_TOOL: i32 = 2105;
pub const ERR_BUILD_FAILED: i32 = 2106;
pub const ERR_START_FAILED: i32 = 2107;
pub const ERR_SOURCE_ERROR: i32 = 2108;
pub const ERR_UPDATE_FAILED: i32 = 2109;
pub const ERR_UNINSTALL_FAILED: i32 = 2110;
pub const ERR_TIP_FAILED: i32 = 2111;
pub const ERR_NOT_INSTALLABLE: i32 = 2112;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecklessErrorCode {
    InvalidParams,
    Internal,
    PluginNotFound,
    NotInstalled,
    AlreadyInstalled,
    AlreadyRunning,
    MissingOption,
    MissingBuildTool,
    BuildFailed,
    StartFailed,
    SourceError,
    UpdateFailed,
    UninstallFailed,
    TipFailed,
    NotInstallable,
}

impl RecklessErrorCode {
    pub const fn code(self) -> i32 {
        match self {
            Self::InvalidParams => ERR_INVALID_PARAMS,
            Self::Internal => ERR_INTERNAL,
            Self::PluginNotFound => ERR_PLUGIN_NOT_FOUND,
            Self::NotInstalled => ERR_NOT_INSTALLED,
            Self::AlreadyInstalled => ERR_ALREADY_INSTALLED,
            Self::AlreadyRunning => ERR_ALREADY_RUNNING,
            Self::MissingOption => ERR_MISSING_OPTION,
            Self::MissingBuildTool => ERR_MISSING_BUILD_TOOL,
            Self::BuildFailed => ERR_BUILD_FAILED,
            Self::StartFailed => ERR_START_FAILED,
            Self::SourceError => ERR_SOURCE_ERROR,
            Self::UpdateFailed => ERR_UPDATE_FAILED,
            Self::UninstallFailed => ERR_UNINSTALL_FAILED,
            Self::TipFailed => ERR_TIP_FAILED,
            Self::NotInstallable => ERR_NOT_INSTALLABLE,
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::InvalidParams => "invalid_params",
            Self::Internal => "internal_error",
            Self::PluginNotFound => "plugin_not_found",
            Self::NotInstalled => "not_installed",
            Self::AlreadyInstalled => "already_installed",
            Self::AlreadyRunning => "already_running",
            Self::MissingOption => "missing_option",
            Self::MissingBuildTool => "missing_build_tool",
            Self::BuildFailed => "build_failed",
            Self::StartFailed => "start_failed",
            Self::SourceError => "source_error",
            Self::UpdateFailed => "update_failed",
            Self::UninstallFailed => "uninstall_failed",
            Self::TipFailed => "tip_failed",
            Self::NotInstallable => "not_installable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecklessError {
    pub kind: RecklessErrorCode,
    pub message: String,
    pub details: Map<String, Value>,
}

impl RecklessError {
    pub fn new(kind: RecklessErrorCode, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            details: Map::new(),
        }
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

impl Display for RecklessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RecklessError {}

pub fn extract_reckless_error(err: &anyhow::Error) -> Option<&RecklessError> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<RecklessError>())
}

pub fn to_rpc_error_with_log(
    err: anyhow::Error,
    fallback_kind: RecklessErrorCode,
    log: Vec<String>,
    id: Option<String>,
) -> anyhow::Error {
    if let Some(re) = extract_reckless_error(&err) {
        let mut data = re.details.clone();
        data.insert("error".to_owned(), Value::String(re.kind.id().to_owned()));
        if let Some(id) = id {
            data.insert("id".to_owned(), Value::String(id));
        }
        data.insert("log".to_owned(), json!(log));
        let payload = json!({
            "code": re.kind.code(),
            "message": re.message,
            "data": Value::Object(data),
        });
        anyhow::anyhow!("{payload}")
    } else {
        let mut data = Map::new();
        data.insert(
            "error".to_owned(),
            Value::String(fallback_kind.id().to_owned()),
        );
        if let Some(id) = id {
            data.insert("id".to_owned(), Value::String(id));
        }
        data.insert("log".to_owned(), json!(log));
        let payload = json!({
            "code": fallback_kind.code(),
            "message": err.to_string(),
            "data": Value::Object(data),
        });
        anyhow::anyhow!("{payload}")
    }
}

pub fn to_rpc_error(
    err: anyhow::Error,
    fallback_kind: RecklessErrorCode,
    logger: RecklessLogger<'_>,
) -> anyhow::Error {
    let (id, log) = logger.into_parts();
    to_rpc_error_with_log(err, fallback_kind, log, Some(id))
}

pub fn rpc_error(
    kind: RecklessErrorCode,
    message: impl Into<String>,
    logger: RecklessLogger<'_>,
) -> anyhow::Error {
    to_rpc_error(RecklessError::new(kind, message).into(), kind, logger)
}

pub fn rpc_error_no_log(kind: RecklessErrorCode, message: impl Into<String>) -> anyhow::Error {
    to_rpc_error_with_log(
        RecklessError::new(kind, message).into(),
        kind,
        Vec::new(),
        None,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{
        ERR_BUILD_FAILED, ERR_MISSING_BUILD_TOOL, RecklessError, RecklessErrorCode,
        to_rpc_error_with_log,
    };

    #[test]
    fn reckless_error_serializes_code_details_and_log() {
        let err: anyhow::Error = RecklessError::new(
            RecklessErrorCode::MissingBuildTool,
            "rust plugin requires cargo",
        )
        .with_detail("tool", "cargo")
        .into();
        let rpc_err = to_rpc_error_with_log(
            err,
            RecklessErrorCode::Internal,
            vec!["INFO: checking sources".to_owned()],
            Some("12345-1".to_owned()),
        );
        let parsed: Value = serde_json::from_str(&rpc_err.to_string()).unwrap();

        assert_eq!(parsed["code"], ERR_MISSING_BUILD_TOOL);
        assert_eq!(parsed["message"], "rust plugin requires cargo");
        assert_eq!(parsed["data"]["error"], "missing_build_tool");
        assert_eq!(parsed["data"]["id"], "12345-1");
        assert_eq!(parsed["data"]["tool"], "cargo");
        assert_eq!(
            parsed["data"]["log"],
            serde_json::json!(["INFO: checking sources"])
        );
    }

    #[test]
    fn fallback_error_uses_fallback_kind_and_attaches_log() {
        let err = anyhow::anyhow!("pip failed");
        let rpc_err = to_rpc_error_with_log(
            err,
            RecklessErrorCode::BuildFailed,
            vec!["ERROR: pip failed".to_owned()],
            None,
        );
        let parsed: Value = serde_json::from_str(&rpc_err.to_string()).unwrap();

        assert_eq!(parsed["code"], ERR_BUILD_FAILED);
        assert_eq!(parsed["message"], "pip failed");
        assert_eq!(parsed["data"]["error"], "build_failed");
        assert!(parsed["data"].get("id").is_none());
        assert_eq!(
            parsed["data"]["log"],
            serde_json::json!(["ERROR: pip failed"])
        );
    }
}
