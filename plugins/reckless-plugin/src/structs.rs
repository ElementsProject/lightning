use std::{
    collections::HashSet,
    fmt::Display,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Error, anyhow};
use clap::{Args, Parser, Subcommand};
use cln_plugin::{Plugin, options};
use cln_rpc::{ClnRpc, model::responses::XpayResponse, notifications::LogLevel};
use jiff::{Timestamp, tz::TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;
use url::Url;

use crate::{
    RECKLESS_NOTIFICATION,
    error::{RecklessError, RecklessErrorCode},
    util::validate_path,
};

#[derive(Clone)]
pub struct PluginState {
    pub reckless_dir: PathBuf,
    pub cln_conf: PathBuf,
    pub cln_global_conf: Option<PathBuf>,
    pub cln_setconfig: PathBuf,
    pub reckless_conf: PathBuf,
    pub github_redir: Option<String>,
    pub rpc: Arc<Mutex<ClnRpc>>,
}
impl PluginState {
    pub fn get_cln_configs(&self) -> Vec<&Path> {
        if let Some(cln_global) = self.cln_global_conf.as_ref() {
            return vec![cln_global, &self.cln_conf, &self.cln_setconfig];
        }

        vec![&self.cln_conf, &self.cln_setconfig]
    }
}

static NEXT_COMMAND_ID: AtomicU64 = AtomicU64::new(1);

fn next_command_id() -> String {
    let seq = NEXT_COMMAND_ID.fetch_add(1, Ordering::Relaxed);
    let ts_ms = Timestamp::now().as_millisecond();
    format!("{ts_ms}-{seq}")
}

pub fn build_reckless_log_notification(
    id: &str,
    seq: u64,
    command: RecklessLogCommand,
    plugin_name: Option<&str>,
    line: &str,
    log_level: LogLevel,
    now: Timestamp,
) -> serde_json::Value {
    let timestamp = u64::try_from(now.as_second()).unwrap_or(0);
    let mut payload = serde_json::Map::new();
    payload.insert("id".to_owned(), json!(id));
    payload.insert("seq".to_owned(), json!(seq));
    payload.insert("command".to_owned(), json!(command));
    if let Some(plugin_name) = plugin_name {
        payload.insert("plugin_name".to_owned(), json!(plugin_name));
    }
    payload.insert("level".to_owned(), json!(log_level));
    payload.insert("log".to_owned(), json!(line));
    payload.insert("timestamp".to_owned(), json!(timestamp));
    serde_json::Value::Object(payload)
}

pub struct RecklessLogger<'a> {
    plugin: &'a Plugin<PluginState>,
    id: String,
    command: RecklessLogCommand,
    plugin_name: Option<String>,
    log: Vec<String>,
    verbose: bool,
}
impl<'a> RecklessLogger<'a> {
    pub fn new(
        plugin: &'a Plugin<PluginState>,
        command: RecklessLogCommand,
        verbose: bool,
    ) -> Self {
        Self {
            plugin,
            id: next_command_id(),
            command,
            plugin_name: None,
            log: Vec::new(),
            verbose,
        }
    }
    pub fn set_plugin_name(&mut self, plugin_name: Option<String>) {
        self.plugin_name = plugin_name;
    }
    pub fn into_parts(self) -> (String, Vec<String>) {
        (self.id, self.log)
    }
    pub async fn log(&mut self, line: &str, log_level: LogLevel) -> Result<(), anyhow::Error> {
        if !self.verbose
            && (log_level == LogLevel::IO
                || log_level == LogLevel::TRACE
                || log_level == LogLevel::DEBUG)
        {
            return Ok(());
        }
        for line in line.split('\n') {
            let seq = self.log.len() as u64;
            match log_level {
                LogLevel::IO => {
                    self.log.push(format!("IO: {line}"));
                    log::trace!("{line}");
                }
                LogLevel::TRACE => {
                    self.log.push(format!("TRACE: {line}"));
                    log::trace!("{line}");
                }
                LogLevel::DEBUG => {
                    self.log.push(format!("DEBUG: {line}"));
                    log::debug!("{line}");
                }
                LogLevel::INFO => {
                    self.log.push(format!("INFO: {line}"));
                    log::info!("{line}");
                }
                LogLevel::UNUSUAL => {
                    self.log.push(format!("WARNING: {line}"));
                    log::warn!("{line}");
                }
                LogLevel::BROKEN => {
                    self.log.push(format!("ERROR: {line}"));
                    log::error!("{line}");
                }
            }

            let payload = build_reckless_log_notification(
                &self.id,
                seq,
                self.command,
                self.plugin_name.as_deref(),
                line,
                log_level,
                Timestamp::now(),
            );
            self.plugin
                .send_custom_notification(RECKLESS_NOTIFICATION.to_owned(), payload)
                .await?;
        }

        Ok(())
    }
}

#[derive(Parser, Debug, Deserialize, PartialEq)]
#[command(
    name = "reckless",
    no_binary_name = true,
    disable_help_flag = true,
    disable_help_subcommand = true
)]
#[allow(clippy::struct_excessive_bools)]
pub struct RecklessArgs {
    #[arg(
        short = 'v',
        long,
        default_value_t = false,
        global = true,
        help = "increase log verbosity from INFO to IO"
    )]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: RecklessCmd,
}

#[derive(Subcommand, Debug, Deserialize, PartialEq)]
pub enum RecklessCmd {
    /// Install a plugin, start it and then persist to config
    Install(InstallArgs),

    /// Stop a plugin and remove it from configs and disk
    Uninstall(TargetArgs),

    /// List plugins available from the sources list
    Listavailable(ListArgs),

    /// Enable a plugin, start it and update config
    Enable(EnableArgs),

    /// Stop a plugin, disable it, remove it from the config, but keep the plugin files
    Disable(TargetArgs),

    /// Manage plugin search sources
    Source(SourceArgs),

    /// Update one or all plugins, supports git references
    Update(UpdateArgs),

    /// List reckless-installed plugins
    Listinstalled,

    /// Tip a plugin author
    Tip(TipArgs),
}

/// Shared args for commands that take one or more plugin name targets
#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct TargetArgs {
    #[arg(help = "name of the plugin")]
    pub target: String,
}

#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct ListArgs {
    #[arg(help = "name of the plugin")]
    pub target: Option<String>,
}

/// `reckless source <subcommand>`
#[derive(Args, Debug, Deserialize, PartialEq)]
#[command(disable_help_subcommand = true)]
pub struct SourceArgs {
    #[command(subcommand)]
    pub subcommand: SourceCmd,
}

#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct InstallArgs {
    #[arg(help = "name of plugin to install")]
    pub target: String,

    #[arg(long, help = "build plugins in debug mode and keep build files")]
    pub developer: bool,

    #[arg(value_parser = parse_key_val, help = "plugin config options in key=value format")]
    pub options: Vec<(String, Option<String>)>,
}

#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct UpdateArgs {
    #[arg(help = "name of plugin to update, leave empty to update all installed plugins")]
    pub target: Option<String>,

    #[arg(long, help = "build plugins in debug mode and keep build files")]
    pub developer: bool,

    #[arg(long, help = "check for updates without installing or restarting")]
    pub check: bool,

    #[arg(
        long,
        help = "ignore stored options and use only the options provided here"
    )]
    pub reset_options: bool,

    #[arg(value_parser = parse_key_val, help = "plugin config options in key=value format")]
    pub options: Vec<(String, Option<String>)>,
}

#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct EnableArgs {
    #[arg(help = "name of plugin to enable")]
    pub target: String,

    #[arg(
        long,
        help = "ignore stored options and use only the options provided here"
    )]
    pub reset_options: bool,

    #[arg(value_parser = parse_key_val, help = "plugin config options in key=value format")]
    pub options: Vec<(String, Option<String>)>,
}

#[allow(clippy::unnecessary_wraps)]
pub fn parse_key_val(s: &str) -> Result<(String, Option<String>), String> {
    if let Some((k, v)) = s.split_once('=') {
        Ok((k.to_owned(), Some(v.to_owned())))
    } else {
        Ok((s.to_owned(), None))
    }
}

#[derive(Args, Debug, Deserialize, PartialEq)]
pub struct TipArgs {
    #[arg(help = "plugin name whose author to tip")]
    pub target: String,

    #[arg(help = "tip amount in msat")]
    pub amount_msat: u64,

    #[arg(help = "tip message")]
    pub payer_note: Option<String>,
}

#[derive(Subcommand, Debug, Deserialize, PartialEq)]
pub enum SourceCmd {
    /// List available plugin sources
    List,

    /// Add a source repository
    Add(TargetArgs),

    /// Remove a plugin source repository
    #[command(aliases = ["rem", "rm"])]
    Remove(TargetArgs),

    /// Refresh cached remote plugin sources
    Refresh(ListArgs),
}

pub fn json_to_argv(value: &serde_json::Value) -> Result<Vec<String>, Error> {
    match value {
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|v| match v {
                serde_json::Value::String(s) => Ok(s.clone()),
                other => Ok(other.to_string()),
            })
            .collect(),
        serde_json::Value::Object(obj) => {
            fn get_flag<'a>(
                key: &'a str,
                obj: &serde_json::Map<String, serde_json::Value>,
                remaining: &mut std::collections::HashSet<&'a str>,
            ) -> Result<bool, Error> {
                remaining.remove(key);
                match obj.get(key) {
                    None => Ok(false),
                    Some(serde_json::Value::Bool(b)) => Ok(*b),
                    Some(other) => Err(anyhow!("\"{key}\" must be a boolean, got: {other}")),
                }
            }

            let mut argv: Vec<String> = Vec::new();
            let mut remaining: HashSet<&str> = obj.keys().map(String::as_str).collect();

            if get_flag("verbose", obj, &mut remaining)? {
                argv.push("-v".to_owned());
            }

            remaining.remove("command");
            let command = obj
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("object form requires a `command` field"))?;
            if command.eq_ignore_ascii_case("unspecified") {
                return Err(anyhow!("`command` must be specified"));
            }
            argv.push(command.to_owned());

            if let Some(sc) = obj.get("subcommand") {
                if !command.eq_ignore_ascii_case("source") {
                    return Err(anyhow!("`subcommand` only valid if `command` is `source`"));
                }
                remaining.remove("subcommand");
                argv.push(
                    sc.as_str()
                        .ok_or_else(|| anyhow!("`subcommand` must be a string"))?
                        .to_owned(),
                );
            }

            if get_flag("developer", obj, &mut remaining)? {
                argv.push("--developer".to_owned());
            }

            if get_flag("check", obj, &mut remaining)? {
                argv.push("--check".to_owned());
            }

            let reset_options = get_flag("reset_options", obj, &mut remaining)?;
            if reset_options {
                argv.push("--reset-options".to_owned());
            }

            let has_target = obj.contains_key("target");
            let has_options = match obj.get("options") {
                Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
                Some(serde_json::Value::Object(map)) => !map.is_empty(),
                Some(_) => true,
                None => false,
            };
            if (has_options || reset_options) && !has_target {
                return Err(anyhow!("`options` and `reset_options` require `target`"));
            }

            for key in ["target", "amount_msat", "payer_note"] {
                remaining.remove(key);
                match obj.get(key) {
                    Some(serde_json::Value::String(s)) => argv.push(s.clone()),
                    Some(other) => argv.push(other.to_string()),
                    None => {}
                }
            }

            if let Some(options_val) = obj.get("options") {
                remaining.remove("options");
                match options_val {
                    serde_json::Value::Array(opts) => {
                        for opt in opts {
                            match opt {
                                serde_json::Value::String(s) => argv.push(s.clone()),
                                _ => return Err(anyhow!("{opt} must be a string")),
                            }
                        }
                    }
                    serde_json::Value::Object(opts_map) => {
                        let mut keys: Vec<&String> = opts_map.keys().collect();
                        keys.sort_unstable();
                        for key in keys {
                            match &opts_map[key] {
                                serde_json::Value::Null => argv.push(key.clone()),
                                serde_json::Value::String(s) => argv.push(format!("{key}={s}")),
                                serde_json::Value::Number(n) => argv.push(format!("{key}={n}")),
                                serde_json::Value::Bool(b) => argv.push(format!("{key}={b}")),
                                serde_json::Value::Array(items) => {
                                    for item in items {
                                        match item {
                                            serde_json::Value::String(s) => {
                                                argv.push(format!("{key}={s}"));
                                            }
                                            serde_json::Value::Number(n) => {
                                                argv.push(format!("{key}={n}"));
                                            }
                                            serde_json::Value::Bool(b) => {
                                                argv.push(format!("{key}={b}"));
                                            }
                                            _ => {
                                                return Err(anyhow!(
                                                    "option `{key}` array entries must be scalar values"
                                                ));
                                            }
                                        }
                                    }
                                }
                                serde_json::Value::Object(_) => {
                                    return Err(anyhow!(
                                        "option `{key}` value cannot be an object"
                                    ));
                                }
                            }
                        }
                    }
                    _ => return Err(anyhow!("`options` must be an object or array of strings")),
                }
            }

            if !remaining.is_empty() {
                let mut unknown: Vec<&str> = remaining.into_iter().collect();
                unknown.sort_unstable();
                return Err(anyhow!("unknown fields: {}", unknown.join(", ")));
            }

            Ok(argv)
        }
        _ => Err(anyhow!("expected array or object")),
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Installer {
    PythonUv,
    PythonUvShebang,
    PythonUvLegacy,
    PoetryVenv,
    PyprojectViaPip,
    Python,
    Nodejs,
    Rust,
    Go,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RecklessLogCommand {
    Install,
    Update,
    Uninstall,
    Enable,
    Disable,
    Source,
    Listavailable,
    Listinstalled,
    Tip,
}

#[derive(Deserialize, Default, Debug)]
pub struct GetManifestResponse {
    pub options: Vec<UntypedConfigOption>,
    pub dynamic: Option<bool>,
}
impl GetManifestResponse {
    pub fn is_dynamic(&self) -> bool {
        self.dynamic.unwrap_or(false)
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct UntypedConfigOption {
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: options::ValueType,
    // pub default: Option<options::Value>,
    // pub description: String,
    // pub deprecated: Option<bool>,
    // pub dynamic: Option<bool>,
    pub multi: Option<bool>,
}
impl UntypedConfigOption {
    // pub fn is_dynamic(&self) -> bool {
    //     self.dynamic.unwrap_or(false)
    // }
    pub fn is_multi(&self) -> bool {
        self.multi.unwrap_or(false)
    }
    // pub fn is_deprecated(&self) -> bool {
    //     self.deprecated.unwrap_or(false)
    // }
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct RecklessManifest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<PathBuf>,
    #[serde(skip_serializing_if = "option_vec_is_empty")]
    pub dependencies: Option<Vec<String>>,
    #[serde(skip_serializing_if = "option_vec_is_empty")]
    pub install_cmd: Option<Vec<String>>,
    #[serde(skip_serializing_if = "option_vec_is_empty")]
    pub required_options: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installable: Option<bool>,
}
impl RecklessManifest {
    pub fn entry_filename(&self) -> Result<&Path, anyhow::Error> {
        Ok(Path::new(
            self.entrypoint
                .as_ref()
                .ok_or_else(|| anyhow!("no entrypoint found"))?
                .file_name()
                .ok_or_else(|| anyhow!("entrypoint has no filename"))?,
        ))
    }
    pub fn entry_filename_str(&self) -> Result<String, anyhow::Error> {
        Ok(self
            .entry_filename()?
            .to_str()
            .ok_or_else(|| anyhow!("entry filename contains invalid utf-8"))?
            .to_owned())
    }
}

#[allow(clippy::ref_option)]
fn option_vec_is_empty<T>(v: &Option<Vec<T>>) -> bool {
    v.as_ref().is_none_or(Vec::is_empty)
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum PluginOrigin {
    LocalPath(PathBuf),
    Url(String),
}
impl Display for PluginOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PluginOrigin::LocalPath(path) => write!(f, "{}", path.display()),
            PluginOrigin::Url(url) => write!(f, "{url}"),
        }
    }
}
fn normalize_git_url(mut url: Url) -> String {
    let trimmed = url.path().trim_end_matches('/');
    let stripped = if trimmed
        .get(trimmed.len().saturating_sub(4)..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".git"))
    {
        trimmed[..trimmed.len() - 4].trim_end_matches('/')
    } else {
        trimmed
    };
    let normalized_path = stripped.to_owned();
    url.set_path(&normalized_path);
    let mut out = url.to_string();
    if normalized_path.is_empty() && out.ends_with('/') {
        out.pop();
    }
    out
}

impl PluginOrigin {
    pub fn new(original_source: &str) -> Result<Self, anyhow::Error> {
        let trimmed = original_source.trim();
        match Url::parse(trimmed) {
            Ok(url) => {
                if matches!(url.scheme(), "http" | "https") {
                    Ok(PluginOrigin::Url(normalize_git_url(url)))
                } else {
                    Err(RecklessError::new(
                        RecklessErrorCode::SourceError,
                        format!(
                            "only http/https are supported for remote git \
                            repositories: {original_source}"
                        ),
                    )
                    .into())
                }
            }
            _ => Ok(PluginOrigin::LocalPath(validate_path(trimmed).map_err(
                |e| RecklessError::new(RecklessErrorCode::SourceError, e.to_string()),
            )?)),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RecklessPlugin {
    plugin_name: String,
    /// URL or path where we got the plugin from, e.g.
    /// <https://github.com/lightningd/plugins>
    origin: PluginOrigin,
    /// path that to the overall repo
    /// e.g. lightningd/plugins
    origin_repo_path: PathBuf,
    /// we might need to traverse deeper into a repo to find the plugin path
    /// e.g. lightningd/plugins/summary
    origin_plugin_path: PathBuf,
    /// always ``reckless_dir/<plugin_name>``
    path: PathBuf,
    /// always ``reckless_dir/<plugin_name>/source/<plugin_name>`` (or a versioned
    /// ``source-<id>/<plugin_name>`` directory after an update)
    source_path: PathBuf,
    metadata: Metadata,
    installer: Installer,
    manifest: RecklessManifest,
    known_options: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    saved_options: Vec<(String, Option<String>)>,
    #[serde(skip)]
    staged_entry_dir: Option<PathBuf>,
}
impl PartialEq for RecklessPlugin {
    fn eq(&self, other: &Self) -> bool {
        self.plugin_name == other.plugin_name
            && self.origin == other.origin
            && self.origin_plugin_path == other.origin_plugin_path
            && self.origin_repo_path == other.origin_repo_path
            && self.path == other.path
    }
}
impl RecklessPlugin {
    pub fn new(
        origin: PluginOrigin,
        origin_plugin_path: PathBuf,
        origin_repo_path: PathBuf,
        name: String,
        reckless_dir: &Path,
        installer: Installer,
        manifest: RecklessManifest,
    ) -> Self {
        let source_path = reckless_dir.join(&name).join("source").join(&name);
        RecklessPlugin {
            path: reckless_dir.join(&name),
            plugin_name: name,
            metadata: Metadata::new(origin.clone()),
            origin,
            origin_plugin_path,
            origin_repo_path,
            source_path,
            installer,
            manifest,
            known_options: Vec::new(),
            saved_options: Vec::new(),
            staged_entry_dir: None,
        }
    }
    pub fn name(&self) -> &str {
        &self.plugin_name
    }
    pub fn origin(&self) -> &PluginOrigin {
        &self.origin
    }
    pub fn origin_plugin_path(&self) -> &PathBuf {
        &self.origin_plugin_path
    }
    pub fn origin_repo_path(&self) -> &PathBuf {
        &self.origin_repo_path
    }
    pub fn path(&self) -> &PathBuf {
        &self.path
    }
    pub fn source_path(&self) -> &PathBuf {
        &self.source_path
    }
    pub fn set_source_path(&mut self, path: PathBuf) {
        self.source_path = path;
    }
    pub fn set_staged_entry_dir(&mut self, dir: Option<PathBuf>) {
        self.staged_entry_dir = dir;
    }
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
    pub fn metadata_mut(&mut self) -> &mut Metadata {
        &mut self.metadata
    }
    pub fn is_local_path(&self) -> bool {
        matches!(self.origin, PluginOrigin::LocalPath(_))
    }
    pub fn installer(&self) -> &Installer {
        &self.installer
    }
    pub fn manifest(&self) -> &RecklessManifest {
        &self.manifest
    }
    pub fn known_options(&self) -> &[String] {
        &self.known_options
    }
    pub fn set_known_options(&mut self, options: Vec<String>) {
        self.known_options = options;
    }
    pub fn saved_options(&self) -> &[(String, Option<String>)] {
        &self.saved_options
    }
    pub fn set_saved_options(&mut self, options: Vec<(String, Option<String>)>) {
        self.saved_options = options;
    }
    pub fn get_entrypath(&self) -> Result<PathBuf, anyhow::Error> {
        let dir = self.staged_entry_dir.as_deref().unwrap_or(&self.path);
        Ok(dir.join(self.manifest().entry_filename()?))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Metadata {
    installation_date: String,
    installation_time: u64,
    original_source: PluginOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_commit: Option<String>,
}
impl Metadata {
    pub fn new(original_source: PluginOrigin) -> Metadata {
        Metadata {
            installation_date: TimeZone::UTC
                .to_datetime(Timestamp::now())
                .date()
                .to_string(),
            installation_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            original_source,
            requested_commit: None,
            installed_commit: None,
        }
    }
    pub fn new_install(
        &mut self,
        installed_commit: Option<String>,
        requested_commit: Option<String>,
    ) {
        self.installation_date = TimeZone::UTC
            .to_datetime(Timestamp::now())
            .date()
            .to_string();
        self.installation_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        self.requested_commit = requested_commit;
        self.installed_commit = installed_commit;
    }
    pub fn requested_commit(&self) -> Option<&str> {
        self.requested_commit.as_deref()
    }
    pub fn set_requested_commit(&mut self, requested_commit: Option<String>) {
        self.requested_commit = requested_commit;
    }
    pub fn installed_commit(&self) -> Option<&str> {
        self.installed_commit.as_deref()
    }
}

#[derive(Debug, Serialize)]
pub struct InstallResponse {
    id: String,
    install: InstallResult,
    log: Vec<String>,
}
impl InstallResponse {
    pub fn new(result: InstallResult, logger: RecklessLogger) -> InstallResponse {
        InstallResponse {
            id: logger.id,
            install: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStatus {
    Enabled,
    RequiresRestart,
    MissingOptions,
    StartFailed,
}

#[derive(Debug, Serialize)]
pub struct InstallResult {
    pub plugin_name: String,
    pub status: InstallStatus,
    pub enabled: bool,
    pub running: bool,
    pub requires_restart: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_options: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    Updated,
    Unchanged,
    UpdateAvailable,
    Skipped,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct UpdateResult {
    pub plugin_name: String,
    pub status: UpdateStatus,
    pub enabled: bool,
    pub running: bool,
    pub requires_restart: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UpdateResponse {
    id: String,
    update: Vec<UpdateResult>,
    log: Vec<String>,
}
impl UpdateResponse {
    pub fn new(result: Vec<UpdateResult>, logger: RecklessLogger) -> UpdateResponse {
        UpdateResponse {
            id: logger.id,
            update: result,
            log: logger.log,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct UninstallResponse {
    id: String,
    uninstall: UninstallResult,
    log: Vec<String>,
}
impl UninstallResponse {
    pub fn new(result: UninstallResult, logger: RecklessLogger) -> UninstallResponse {
        UninstallResponse {
            id: logger.id,
            uninstall: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct UninstallResult {
    pub plugin_name: String,
    pub requires_restart: bool,
}
#[derive(Debug, Serialize)]
pub struct EnableResponse {
    id: String,
    enable: EnableResult,
    log: Vec<String>,
}
impl EnableResponse {
    pub fn new(result: EnableResult, logger: RecklessLogger) -> EnableResponse {
        EnableResponse {
            id: logger.id,
            enable: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct EnableResult {
    pub plugin_name: String,
    pub running: bool,
    pub requires_restart: bool,
}
#[derive(Debug, Serialize)]
pub struct DisableResponse {
    id: String,
    disable: DisableResult,
    log: Vec<String>,
}
impl DisableResponse {
    pub fn new(result: DisableResult, logger: RecklessLogger) -> DisableResponse {
        DisableResponse {
            id: logger.id,
            disable: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct DisableResult {
    pub plugin_name: String,
    pub running: bool,
    pub requires_restart: bool,
}

#[derive(Debug, Serialize)]
pub struct ListavailableResponse {
    id: String,
    listavailable: Vec<ListavailableResult>,
    log: Vec<String>,
}
impl ListavailableResponse {
    pub fn new(result: Vec<ListavailableResult>, logger: RecklessLogger) -> ListavailableResponse {
        ListavailableResponse {
            id: logger.id,
            listavailable: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Serialize)]
pub struct ListavailableResult {
    plugin_name: String,
    origin: PluginOrigin,
    installer: Installer,
    installed: bool,
    installable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing_tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unavailable_reason: Option<String>,
    manifest: RecklessManifest,
}
impl ListavailableResult {
    pub fn new(
        plugin: RecklessPlugin,
        installed: bool,
        missing_tool: Option<String>,
        unavailable_reason: Option<String>,
    ) -> Self {
        let (installable, unavailable_reason) = if missing_tool.is_some() {
            (false, unavailable_reason)
        } else if plugin.manifest.installable == Some(false) {
            (
                false,
                unavailable_reason.or_else(|| {
                    Some("plugin is marked not installable in its manifest".to_owned())
                }),
            )
        } else {
            (true, None)
        };
        ListavailableResult {
            plugin_name: plugin.plugin_name,
            origin: plugin.origin,
            installer: plugin.installer,
            installed,
            installable,
            missing_tool,
            unavailable_reason,
            manifest: plugin.manifest,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ListinstalledResponse {
    id: String,
    listinstalled: Vec<ListinstalledResult>,
    log: Vec<String>,
}
impl ListinstalledResponse {
    pub fn new(result: Vec<ListinstalledResult>, logger: RecklessLogger) -> ListinstalledResponse {
        ListinstalledResponse {
            id: logger.id,
            listinstalled: result,
            log: logger.log,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledOption {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ListinstalledResult {
    plugin_name: String,
    installation_date: String,
    installation_time: u64,
    original_source: PluginOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_commit: Option<String>,
    enabled: bool,
    running: bool,
    options: Vec<InstalledOption>,
    #[serde(skip_serializing_if = "Option::is_none")]
    short_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    long_description: Option<String>,
}
impl ListinstalledResult {
    pub fn new(
        rl_plugin: RecklessPlugin,
        plugin_name: String,
        enabled: bool,
        running: bool,
        options: Vec<InstalledOption>,
    ) -> ListinstalledResult {
        let metadata = rl_plugin.metadata;
        let manifest = rl_plugin.manifest;
        ListinstalledResult {
            plugin_name,
            installation_date: metadata.installation_date,
            installation_time: metadata.installation_time,
            original_source: metadata.original_source,
            requested_commit: metadata.requested_commit,
            installed_commit: metadata.installed_commit,
            enabled,
            running,
            options,
            short_description: manifest.short_description,
            long_description: manifest.long_description,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SourcesResponse {
    id: String,
    sources: Vec<PluginOrigin>,
    log: Vec<String>,
}
impl SourcesResponse {
    pub fn new(result: Vec<PluginOrigin>, logger: RecklessLogger) -> SourcesResponse {
        SourcesResponse {
            id: logger.id,
            sources: result,
            log: logger.log,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TipResponse {
    id: String,
    tip: XpayResponse,
    log: Vec<String>,
}
impl TipResponse {
    pub fn new(result: XpayResponse, logger: RecklessLogger) -> TipResponse {
        TipResponse {
            id: logger.id,
            tip: result,
            log: logger.log,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use serde_json::json;

    use crate::structs::{
        EnableArgs, InstallArgs, RecklessArgs, RecklessCmd, SourceArgs, SourceCmd, TargetArgs,
        TipArgs, UpdateArgs, json_to_argv,
    };

    #[test]
    fn test_object_input() {
        let enable = json!({
            "command": "enable",
            "target": "plugin_name",
            "verbose": true
        });
        let argv = json_to_argv(&enable).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: true,
                command: RecklessCmd::Enable(EnableArgs {
                    target: "plugin_name".to_owned(),
                    reset_options: false,
                    options: vec![]
                })
            }
        );

        let enable_opts = json!({
            "command": "enable",
            "target": "plugin_name",
            "reset_options": true,
            "options": ["test-option=value"]
        });
        let argv = json_to_argv(&enable_opts).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Enable(EnableArgs {
                    target: "plugin_name".to_owned(),
                    reset_options: true,
                    options: vec![("test-option".to_owned(), Some("value".to_owned()))]
                })
            }
        );

        let update_reset = json!({
            "command": "update",
            "target": "plugin_name",
            "reset_options": true,
            "options": {"int-opt": 9}
        });
        let argv = json_to_argv(&update_reset).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Update(UpdateArgs {
                    target: Some("plugin_name".to_owned()),
                    developer: false,
                    check: false,
                    reset_options: true,
                    options: vec![("int-opt".to_owned(), Some("9".to_owned()))]
                })
            }
        );

        let src_refresh_all = json!({
            "command": "source",
            "subcommand": "refresh"
        });
        let argv = json_to_argv(&src_refresh_all).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Source(SourceArgs {
                    subcommand: SourceCmd::Refresh(crate::structs::ListArgs { target: None })
                })
            }
        );

        let src_refresh_one = json!({
            "command": "source",
            "subcommand": "refresh",
            "target": "https://github.com/lightningd/plugins"
        });
        let argv = json_to_argv(&src_refresh_one).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Source(SourceArgs {
                    subcommand: SourceCmd::Refresh(crate::structs::ListArgs {
                        target: Some("https://github.com/lightningd/plugins".to_owned())
                    })
                })
            }
        );

        let install = json!({
            "command": "install",
            "target": "plugin_name",
            "options": ["test-option=value"],
            "verbose": true,
            "developer": true
        });
        let argv = json_to_argv(&install).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: true,
                command: RecklessCmd::Install(InstallArgs {
                    target: "plugin_name".to_owned(),
                    developer: true,
                    options: vec![("test-option".to_owned(), Some("value".to_owned()))]
                })
            }
        );

        let source = json!({
            "command": "source",
            "subcommand": "add",
            "target": "plugin_name",
            "verbose": true
        });
        let argv = json_to_argv(&source).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: true,
                command: RecklessCmd::Source(SourceArgs {
                    subcommand: SourceCmd::Add(TargetArgs {
                        target: "plugin_name".to_owned()
                    })
                })
            }
        );

        let tip = json!({
            "command": "tip",
            "target": "offer1",
            "amount_msat": 1000,
            "payer_note": "test note",
            "verbose": true
        });
        let argv = json_to_argv(&tip).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: true,
                command: RecklessCmd::Tip(TipArgs {
                    target: "offer1".to_owned(),
                    amount_msat: 1000,
                    payer_note: Some("test note".to_owned())
                })
            }
        );
    }

    #[test]
    fn test_object_invalid() {
        let typo = json!({
            "commnd": "enable",
            "target": "plugin_name",
            "verbose": true
        });
        assert!(json_to_argv(&typo).is_err());

        let extra = json!({
            "command": "enable",
            "target": "plugin_name",
            "verbose": true,
            "invalid": "none",
        });
        assert!(json_to_argv(&extra).is_err());

        let unspecified = json!({
            "command": "unspecified",
            "target": "plugin_name",
        });
        assert!(json_to_argv(&unspecified).is_err());

        let bad_options = json!({
            "command": "install",
            "target": "plugin_name",
            "options": 42,
        });
        assert!(json_to_argv(&bad_options).is_err());

        let options_without_target = json!({
            "command": "update",
            "options": {"int-opt": 5},
        });
        assert!(json_to_argv(&options_without_target).is_err());

        let empty_options_without_target = json!({
            "command": "listinstalled",
            "options": {},
        });
        assert_eq!(
            RecklessArgs::try_parse_from(json_to_argv(&empty_options_without_target).unwrap())
                .unwrap(),
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Listinstalled,
            }
        );
    }

    #[test]
    fn test_object_options_and_installer_casing() {
        use super::Installer;

        let install = json!({
            "command": "install",
            "target": "plugin_name",
            "options": {
                "required-opt": "foo",
                "int-opt": 7,
                "bool-opt": true,
                "flag-opt": null,
                "multi-opt": ["a", "b"]
            }
        });
        let argv = json_to_argv(&install).unwrap();
        let rl_args = RecklessArgs::try_parse_from(argv).unwrap();
        assert_eq!(
            rl_args,
            RecklessArgs {
                verbose: false,
                command: RecklessCmd::Install(InstallArgs {
                    target: "plugin_name".to_owned(),
                    developer: false,
                    options: vec![
                        ("bool-opt".to_owned(), Some("true".to_owned())),
                        ("flag-opt".to_owned(), None),
                        ("int-opt".to_owned(), Some("7".to_owned())),
                        ("multi-opt".to_owned(), Some("a".to_owned())),
                        ("multi-opt".to_owned(), Some("b".to_owned())),
                        ("required-opt".to_owned(), Some("foo".to_owned())),
                    ],
                }),
            }
        );

        assert_eq!(
            serde_json::to_value(Installer::PythonUvShebang).unwrap(),
            json!("python_uv_shebang")
        );
        assert_eq!(
            serde_json::to_value(Installer::PoetryVenv).unwrap(),
            json!("poetry_venv")
        );
    }

    #[test]
    fn test_reckless_log_notification_matches_cln_rpc_schema() {
        use cln_rpc::notifications::{
            LogLevel, Notification, RecklessLogCommand as RpcRecklessLogCommand, RecklessLogLevel,
        };
        use jiff::Timestamp;

        use super::{RecklessLogCommand, build_reckless_log_notification};

        let now = Timestamp::now();
        let expected_ts = u64::try_from(now.as_second()).unwrap();
        let with_plugin = build_reckless_log_notification(
            "1735689600000-1",
            0,
            RecklessLogCommand::Install,
            Some("testplugpass"),
            "installing plugin",
            LogLevel::INFO,
            now,
        );
        assert!(with_plugin.get("time").is_none());
        let notif: Notification =
            serde_json::from_value(json!({ "reckless_log": with_plugin })).unwrap();
        match notif {
            Notification::RecklessLog(n) => {
                assert_eq!(n.id, "1735689600000-1");
                assert_eq!(n.seq, 0);
                assert_eq!(n.command, RpcRecklessLogCommand::INSTALL);
                assert_eq!(n.plugin_name.as_deref(), Some("testplugpass"));
                assert_eq!(n.level, RecklessLogLevel::INFO);
                assert_eq!(n.log, "installing plugin");
                assert_eq!(n.timestamp, expected_ts);
            }
            other => panic!("expected RecklessLog notification, got {other:?}"),
        }

        let without_plugin = build_reckless_log_notification(
            "1735689600000-2",
            1,
            RecklessLogCommand::Source,
            None,
            "cloning repo",
            LogLevel::DEBUG,
            now,
        );
        assert!(without_plugin.get("plugin_name").is_none());
        assert!(without_plugin.get("time").is_none());
        let notif: Notification =
            serde_json::from_value(json!({ "reckless_log": without_plugin })).unwrap();
        match notif {
            Notification::RecklessLog(n) => {
                assert_eq!(n.id, "1735689600000-2");
                assert_eq!(n.seq, 1);
                assert_eq!(n.command, RpcRecklessLogCommand::SOURCE);
                assert_eq!(n.plugin_name, None);
                assert_eq!(n.level, RecklessLogLevel::DEBUG);
                assert_eq!(n.log, "cloning repo");
                assert_eq!(n.timestamp, expected_ts);
            }
            other => panic!("expected RecklessLog notification, got {other:?}"),
        }
    }

    #[test]
    fn test_plugin_origin_normalizes_git_urls() {
        use crate::structs::PluginOrigin;

        let canonical =
            PluginOrigin::new("https://github.com/Ride-The-Lightning/c-lightning-REST").unwrap();
        for variant in [
            "https://github.com/Ride-The-Lightning/c-lightning-REST.git",
            "https://github.com/Ride-The-Lightning/c-lightning-REST/",
            "https://github.com/Ride-The-Lightning/c-lightning-REST.git/",
            "https://github.com/Ride-The-Lightning/c-lightning-REST.GIT",
            "HTTPS://GitHub.COM/Ride-The-Lightning/c-lightning-REST.git",
            "https://github.com:443/Ride-The-Lightning/c-lightning-REST.git",
        ] {
            let parsed = PluginOrigin::new(variant).unwrap();
            assert_eq!(parsed, canonical, "variant {variant} should match");
            assert_eq!(
                parsed.to_string(),
                "https://github.com/Ride-The-Lightning/c-lightning-REST"
            );
        }

        // A repository name merely ending in "git" (without leading dot) is preserved.
        let mygit = PluginOrigin::new("https://github.com/owner/mygit").unwrap();
        assert_eq!(mygit.to_string(), "https://github.com/owner/mygit");
    }
}
