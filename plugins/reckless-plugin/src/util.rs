use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
    time::Duration,
};

use anyhow::anyhow;
use cln_plugin::{Plugin, options};
use cln_rpc::{
    codec::MultiLineCodec,
    model::{requests::PluginRequest, responses::PluginPlugins},
    notifications::LogLevel,
    primitives::PluginSubcommand,
};
use futures::StreamExt;
use sha2::{Digest, Sha256};
use tokio::{
    fs::{self, OpenOptions},
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
    time::timeout,
};
use tokio_util::codec::FramedRead;
use url::Url;
use which::which;

use crate::{
    error::{RecklessError, RecklessErrorCode},
    structs::{
        GetManifestResponse, InstalledOption, Installer, PluginOrigin, PluginState, RecklessLogger,
        RecklessManifest, RecklessPlugin, parse_key_val,
    },
};

const DEFAULT_REPO: &str = "https://github.com/lightningd/plugins";
const RECKLESS_CONFIG_HEADER: &str = "# This configuration file is managed by reckless to \
activate and disable\n# reckless-installed plugins\n\n";

pub async fn run_logged_command(
    mut command: Command,
    logger: &mut RecklessLogger<'_>,
) -> Result<String, anyhow::Error> {
    let mut cmd_str = format!(
        "`{} {}`",
        command
            .as_std()
            .get_program()
            .to_str()
            .ok_or_else(|| anyhow!("command program contains invalid utf-8"))?,
        command
            .as_std()
            .get_args()
            .map(|arg| arg
                .to_str()
                .ok_or_else(|| anyhow!("command argument contains invalid utf-8")))
            .collect::<Result<Vec<_>, anyhow::Error>>()?
            .join(" "),
    );
    if let Some(cwd) = command.as_std().get_current_dir() {
        cmd_str = format!("{} (cwd: {})", cmd_str, cwd.display());
    }
    logger
        .log(&format!("running command: {cmd_str}"), LogLevel::INFO)
        .await?;

    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn()?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to capture stdout"))?;

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("failed to capture stderr"))?;

    let mut stdout_lines = BufReader::new(stdout).lines();
    let mut stderr_lines = BufReader::new(stderr).lines();

    let mut stdout_done = false;
    let mut stderr_done = false;

    let mut stdout_buf = String::new();
    let mut stderr_last = String::new();

    loop {
        if stdout_done && stderr_done {
            break;
        }

        tokio::select! {
            line = stdout_lines.next_line(), if !stdout_done => {
                match line? {
                    Some(line) => {
                        logger.log(&line, LogLevel::INFO).await?;
                        stdout_buf.push_str(&line);
                        stdout_buf.push('\n');
                    }
                    None => {
                        stdout_done = true;
                    }
                }
            }

            line = stderr_lines.next_line(), if !stderr_done => {
                match line? {
                    Some(line) => {
                        logger.log(&line, LogLevel::UNUSUAL).await?;
                        stderr_last = line;
                    }
                    None => {
                        stderr_done = true;
                    }
                }
            }
        }
    }

    let status = child.wait().await?;

    if !status.success() {
        return Err(anyhow!("command {cmd_str} failed: {stderr_last}"));
    }

    Ok(stdout_buf.trim().to_owned())
}

pub async fn get_plugin_manifest(
    entrypoint: &PathBuf,
    logger: &mut RecklessLogger<'_>,
) -> Result<GetManifestResponse, anyhow::Error> {
    let line = format!("getmanifest: {}", entrypoint.display());
    logger.log(&line, LogLevel::DEBUG).await?;

    let mut child = Command::new(entrypoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| RecklessError::new(RecklessErrorCode::StartFailed, e.to_string()))?;

    let line = format!("spawned: {}", entrypoint.display());
    logger.log(&line, LogLevel::DEBUG).await?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("could not take stdin handle"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("could not take stdout handle"))?;
    let stderr_task = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 512];
            while let Ok(n) = stderr.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                if buf.len() < 4096 {
                    let take = (4096 - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            String::from_utf8_lossy(&buf).trim().to_owned()
        })
    });

    logger.log("took stdin/stdout", LogLevel::DEBUG).await?;

    let mut reader = FramedRead::new(stdout, MultiLineCodec::default());

    // CLN plugin handshake: simulate lightningd sending getmanifest
    let getmanifest = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "reckless-1",
        "method": "getmanifest",
        "params": {}
    });

    let write_res: Result<(), anyhow::Error> = async {
        stdin.write_all(getmanifest.to_string().as_bytes()).await?;
        stdin.write_all(b"\n\n").await?;
        stdin.flush().await?;
        Ok(())
    }
    .await;

    let result = if let Err(e) = write_res {
        Err(anyhow::Error::new(RecklessError::new(
            RecklessErrorCode::StartFailed,
            format!("failed to send getmanifest request: {e}"),
        )))
    } else {
        logger.log("requested manifest", LogLevel::DEBUG).await?;

        let timed = timeout(Duration::from_secs(10), async {
            let mut message_count = 0;

            loop {
                let message = reader.next().await.ok_or_else(|| {
                    RecklessError::new(
                        RecklessErrorCode::StartFailed,
                        "plugin exited before sending getmanifest response",
                    )
                })??;

                message_count += 1;

                if message_count > 100 {
                    return Err(anyhow::Error::new(RecklessError::new(
                        RecklessErrorCode::StartFailed,
                        "plugin send alot, but no manifest found",
                    )));
                }

                let line = format!("got message: `{message}`");
                logger.log(&line, LogLevel::TRACE).await?;

                let mut json = match serde_json::from_str::<serde_json::Value>(&message) {
                    Ok(v) => v,
                    Err(e) => {
                        logger.log(&e.to_string(), LogLevel::TRACE).await?;
                        continue;
                    }
                };

                let line = format!("got json: {json:#?}");
                logger.log(&line, LogLevel::TRACE).await?;

                if json.get("id") == Some(&serde_json::Value::String("reckless-1".into())) {
                    let result = json
                        .get_mut("result")
                        .ok_or_else(|| {
                            RecklessError::new(
                                RecklessErrorCode::StartFailed,
                                "invalid getmanifest response, no `result`",
                            )
                        })?
                        .take();

                    return Ok(result);
                }
            }
        })
        .await;

        match timed {
            Ok(inner) => inner,
            Err(_) => Err(anyhow::Error::new(RecklessError::new(
                RecklessErrorCode::StartFailed,
                "timed out reading getmanifest response",
            ))),
        }
    };

    drop(stdin);
    logger.log("dropped stdin", LogLevel::DEBUG).await?;

    let _ = child.start_kill();
    logger.log("child exited", LogLevel::DEBUG).await?;

    let _ = child.wait().await;
    logger.log("waited for child", LogLevel::DEBUG).await?;

    let result = match result {
        Ok(v) => {
            if let Some(t) = stderr_task {
                t.abort();
            }
            v
        }
        Err(e) => {
            let stderr_summary = if let Some(t) = stderr_task {
                match timeout(Duration::from_secs(1), t).await {
                    Ok(Ok(s)) => s
                        .lines()
                        .rev()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .map(ToOwned::to_owned),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(stderr_line) = stderr_summary {
                let msg = format!("{e}: {stderr_line}");
                return Err(RecklessError::new(RecklessErrorCode::StartFailed, msg).into());
            }
            return Err(e);
        }
    };

    let parsed: GetManifestResponse = serde_json::from_value(result.clone())?;
    let line = format!("got manifest: {parsed:#?}");
    logger.log(&line, LogLevel::DEBUG).await?;

    Ok(parsed)
}

pub fn parse_options(
    manifest: &GetManifestResponse,
    options: &[(String, Option<String>)],
) -> Result<Vec<(String, Option<options::Value>)>, anyhow::Error> {
    let manifest_options: HashMap<_, _> = manifest
        .options
        .iter()
        .map(|opt| (&opt.name, opt))
        .collect();

    let mut seen = HashSet::new();

    let mut result = Vec::new();

    for (option_name, value_str) in options {
        let manifest_opt = manifest_options.get(option_name).ok_or_else(|| {
            RecklessError::new(
                RecklessErrorCode::InvalidParams,
                format!("option {option_name} not found in manifest"),
            )
        })?;

        if !manifest_opt.is_multi() && !seen.insert(option_name) {
            return Err(RecklessError::new(
                RecklessErrorCode::InvalidParams,
                format!("{option_name} is not a multi option"),
            )
            .into());
        }

        let value = match (&manifest_opt.value_type, value_str) {
            (cln_plugin::options::ValueType::String, Some(v)) => {
                Some(options::Value::String(v.clone()))
            }
            (cln_plugin::options::ValueType::Integer, Some(v)) => {
                let parsed = i64::from_str(v).map_err(|e| {
                    RecklessError::new(
                        RecklessErrorCode::InvalidParams,
                        format!("invalid integer value for {option_name}: {e}"),
                    )
                })?;
                Some(options::Value::Integer(parsed))
            }
            (cln_plugin::options::ValueType::Boolean, Some(v)) => {
                let parsed = bool::from_str(v).map_err(|e| {
                    RecklessError::new(
                        RecklessErrorCode::InvalidParams,
                        format!("invalid boolean value for {option_name}: {e}"),
                    )
                })?;
                Some(options::Value::Boolean(parsed))
            }
            (cln_plugin::options::ValueType::Flag, None) => None,
            (cln_plugin::options::ValueType::Flag, Some(v)) if v.is_empty() || v == "true" => None,
            _ => {
                return Err(RecklessError::new(
                    RecklessErrorCode::InvalidParams,
                    format!(
                        "Invalid option value, expected {:#?} for {option_name}",
                        manifest_opt.value_type
                    ),
                )
                .into());
            }
        };

        result.push((option_name.clone(), value));
    }

    Ok(result)
}

pub fn format_parsed_options(
    parsed: &[(String, Option<options::Value>)],
) -> Result<Vec<(String, Option<String>)>, anyhow::Error> {
    parsed
        .iter()
        .map(|(name, value)| {
            let value_str = match value {
                Some(v) => match v {
                    options::Value::String(s) => Some(s.clone()),
                    options::Value::Integer(i) => Some(i.to_string()),
                    options::Value::Boolean(b) => Some(b.to_string()),
                    _ => return Err(anyhow!("Unsupported value type for option: {value:?}")),
                },
                // Flags don't have a value and must have just the option name
                None => None,
            };
            Ok((name.clone(), value_str))
        })
        .collect()
}

pub fn merge_options(
    base: &[(String, Option<String>)],
    overrides: &[(String, Option<String>)],
) -> Vec<(String, Option<String>)> {
    let override_keys: HashSet<&str> = overrides.iter().map(|(k, _)| k.as_str()).collect();
    let mut merged: Vec<(String, Option<String>)> = base
        .iter()
        .filter(|(k, _)| !override_keys.contains(k.as_str()))
        .cloned()
        .collect();
    merged.extend(overrides.iter().cloned());
    merged
}

pub fn options_match(a: &[(String, Option<String>)], b: &[(String, Option<String>)]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut a_sorted = a.to_vec();
    let mut b_sorted = b.to_vec();
    a_sorted.sort();
    b_sorted.sort();
    a_sorted == b_sorted
}

pub fn repo_path_from_url(url: &Url) -> Result<PathBuf, anyhow::Error> {
    let mut segments = url
        .path_segments()
        .ok_or_else(|| RecklessError::new(RecklessErrorCode::SourceError, "No paths in git URL"))?
        .filter(|s| !s.is_empty());
    let last = segments.next_back().ok_or_else(|| {
        RecklessError::new(
            RecklessErrorCode::SourceError,
            "Missing repo name in git URL",
        )
    })?;

    let repo_name = if last
        .get(last.len().saturating_sub(4)..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".git"))
    {
        &last[..last.len() - 4]
    } else {
        last
    };

    if repo_name.is_empty() {
        return Err(RecklessError::new(
            RecklessErrorCode::SourceError,
            "could not determine repo name",
        )
        .into());
    }

    let repo_owner = segments.next_back().ok_or_else(|| {
        RecklessError::new(
            RecklessErrorCode::SourceError,
            "Missing repo owner in git URL",
        )
    })?;

    for segment in segments {
        if segment == "tree" {
            return Err(RecklessError::new(
                RecklessErrorCode::SourceError,
                "Please provide a URL with only the repo owner and name, not a tree reference. \
                You can specify a branch when installing a plugin.",
            )
            .into());
        }
    }

    Ok(PathBuf::from(repo_owner).join(repo_name))
}

pub async fn init_plugin_repo(
    plugin: &Plugin<PluginState>,
    mut url: Url,
    refresh: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<PathBuf, anyhow::Error> {
    let repo_path = plugin.state().reckless_dir.join(repo_path_from_url(&url)?);
    let line = format!("initializing repo `{url}` in: `{}`", repo_path.display());
    logger.log(&line, LogLevel::DEBUG).await?;

    if repo_path.exists() && !refresh {
        let line = format!("using cached local source: `{}`", repo_path.display());
        logger.log(&line, LogLevel::DEBUG).await?;
        return Ok(repo_path);
    }

    if let Some(domain) = url.domain() {
        if domain == "github.com" {
            if let Some(github_redir) = &plugin.state().github_redir {
                let line = format!("using github redirect: file://{github_redir}");
                logger.log(&line, LogLevel::INFO).await?;
                url = Url::from_str(&format!("file://{github_redir}")).map_err(|e| {
                    RecklessError::new(RecklessErrorCode::SourceError, e.to_string())
                })?;
            }
        }
    }

    let map_source_err = |e: anyhow::Error| -> anyhow::Error {
        RecklessError::new(RecklessErrorCode::SourceError, e.to_string()).into()
    };

    if repo_path.exists() {
        let mut command = Command::new("git");
        command
            .args(["remote", "set-head", "origin", "-a"])
            .current_dir(&repo_path);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["symbolic-ref", "refs/remotes/origin/HEAD", "--short"])
            .current_dir(&repo_path);
        let default_branch = run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;
        let default_branch = default_branch.trim_start_matches("origin/");

        let mut command = Command::new("git");
        command
            .args(["checkout", default_branch])
            .current_dir(&repo_path);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command.args(["pull", "--ff-only"]).current_dir(&repo_path);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "sync", "--recursive"])
            .current_dir(&repo_path);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args([
                "submodule",
                "update",
                "--init",
                "--recursive",
                "--jobs",
                "8",
            ])
            .current_dir(&repo_path);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;
    } else {
        let repo_path_str = repo_path
            .to_str()
            .ok_or_else(|| RecklessError::new(RecklessErrorCode::SourceError, "path is invalid"))?;
        let mut command = Command::new("git");
        command.args([
            "clone",
            "--recursive",
            "--jobs",
            "8",
            url.as_str(),
            repo_path_str,
        ]);
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;
    }

    Ok(repo_path)
}

pub struct SourceSearchResult {
    pub plugins: HashMap<String, RecklessPlugin>,
    pub missing_tools: HashMap<String, RecklessError>,
}

#[derive(Debug, Clone)]
pub struct DetectedInstaller {
    pub installer: Installer,
    pub missing_tool: Option<String>,
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    pub plugin: RecklessPlugin,
    pub missing_tool: Option<String>,
    pub unavailable_reason: Option<String>,
}

pub async fn find_plugin_locs(
    reckless_dir: &Path,
    origin: String,
    repo_dir: PathBuf,
    max_depth: usize,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<DiscoveredPlugin>, anyhow::Error> {
    let line = format!("trying to find plugins in: `{}`", repo_dir.display());
    logger.log(&line, LogLevel::DEBUG).await?;

    let mut discovered = Vec::new();
    let mut seen_names = HashSet::new();

    let mut queue = VecDeque::new();
    queue.push_back((repo_dir.clone(), 0usize));

    while let Some((path, depth)) = queue.pop_front() {
        if depth > max_depth {
            continue;
        }

        if depth == 1 {
            if let Some(name) = path.file_name().and_then(|p| p.to_str()) {
                if name.eq("archived")
                    || name.eq(".git")
                    || name.eq(".venv")
                    || name.eq(".ci")
                    || name.eq(".github")
                {
                    continue;
                }
            }
        }

        let Some(name) = path.file_name().and_then(|p| p.to_str()) else {
            continue;
        };

        let detected = match read_reckless_manifest(&path).await {
            Ok(m) => {
                let mut rl_manifest = m.unwrap_or_default();
                detect_installer_info(&path, &mut rl_manifest)
                    .await
                    .map(|info| (info, rl_manifest))
            }
            Err(e) => Err(anyhow!("invalid manifest: {e}")),
        };

        match detected {
            Ok((info, rl_manifest)) => {
                let norm_name = normalize_plugin_name(name);
                if seen_names.insert(norm_name.clone()) {
                    let plugin_origin = PluginOrigin::new(&origin)?;
                    discovered.push(DiscoveredPlugin {
                        plugin: RecklessPlugin::new(
                            plugin_origin,
                            path.clone(),
                            repo_dir.clone(),
                            norm_name,
                            reckless_dir,
                            info.installer,
                            rl_manifest,
                        ),
                        missing_tool: info.missing_tool,
                        unavailable_reason: info.unavailable_reason,
                    });
                }

                continue;
            }
            Err(e) => {
                let line = format!("could not detect installer for {}: {e}", path.display());
                logger.log(&line, LogLevel::UNUSUAL).await?;
            }
        }

        if depth == max_depth {
            continue;
        }

        let Ok(mut entries) = fs::read_dir(&path).await else {
            continue;
        };

        let mut child_paths = Vec::new();
        while let Ok(Some(entry)) = entries.next_entry().await {
            let Ok(file_type) = entry.file_type().await else {
                continue;
            };

            if file_type.is_symlink() {
                continue;
            }

            if !file_type.is_dir() {
                continue;
            }

            child_paths.push(entry.path());
        }
        child_paths.sort();
        for child_path in child_paths {
            queue.push_back((child_path, depth + 1));
        }
    }

    Ok(discovered)
}

async fn file_hash(path: &Path) -> Result<Vec<u8>, anyhow::Error> {
    let file = fs::File::open(path).await?;
    let mut reader = BufReader::new(file);

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }

        hasher.update(&buf[..n]);
    }

    Ok(hasher.finalize().to_vec())
}

async fn files_differ(src: &Path, dst: &Path) -> Result<bool, anyhow::Error> {
    let Ok(dst_meta) = fs::metadata(dst).await else {
        return Ok(true);
    };

    let src_meta = fs::metadata(src).await?;

    if src_meta.len() != dst_meta.len() {
        return Ok(true);
    }

    let src_hash = file_hash(src).await?;
    let dst_hash = file_hash(dst).await?;

    Ok(src_hash != dst_hash)
}

pub async fn copy_dir_all(
    src: &Path,
    dst: &Path,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    let line = format!("copying from: {} -> {}", src.display(), dst.display());
    logger.log(&line, LogLevel::DEBUG).await?;

    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];

    while let Some((src, dst)) = stack.pop() {
        fs::create_dir_all(&dst).await?;

        let line = format!("reading dir: {}", src.display());
        logger.log(&line, LogLevel::DEBUG).await?;

        let mut entries = fs::read_dir(&src).await?;

        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();

            let line = format!("processing: {}", name.to_string_lossy());
            logger.log(&line, LogLevel::DEBUG).await?;

            if name == ".venv" || name == ".git" {
                let line = format!("skipping {}", entry.path().display());
                logger.log(&line, LogLevel::DEBUG).await?;
                continue;
            }

            let src_path = entry.path();
            let dst_path = dst.join(&name);

            // IMPORTANT: do not follow symlinks here
            let meta = fs::symlink_metadata(&src_path).await?;
            let file_type = meta.file_type();

            if meta.file_type().is_symlink() {
                match fs::metadata(&src_path).await {
                    Ok(target_meta) => {
                        if target_meta.is_dir() {
                            stack.push((src_path, dst_path));
                        } else {
                            fs::copy(&src_path, &dst_path).await?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let line = format!("skipping broken symlink: {}", src_path.display());
                        logger.log(&line, LogLevel::UNUSUAL).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            } else if file_type.is_dir() {
                stack.push((src_path, dst_path));
            } else if file_type.is_file() && files_differ(&src_path, &dst_path).await? {
                let line = format!("copying file {}", src_path.display());
                logger.log(&line, LogLevel::DEBUG).await?;
                fs::copy(&src_path, &dst_path).await?;
            }
        }
    }

    let line = "copying: done";
    logger.log(line, LogLevel::DEBUG).await?;
    Ok(())
}

pub async fn write_metadata(rl_plugin: &RecklessPlugin) -> Result<(), anyhow::Error> {
    let install_dir = Path::new(rl_plugin.path());

    if !install_dir.is_dir() {
        return Err(anyhow!("{} is not a directory", install_dir.display()));
    }

    fs::write(
        install_dir.join(".metadata.json"),
        serde_json::to_string_pretty(rl_plugin)?,
    )
    .await?;

    Ok(())
}

pub async fn read_metadata(
    plugin_name: &str,
    plugin_dir: &Path,
) -> Result<RecklessPlugin, anyhow::Error> {
    if !plugin_dir.exists() {
        return Err(RecklessError::new(
            RecklessErrorCode::NotInstalled,
            format!("{plugin_name} is not installed"),
        )
        .into());
    }

    let metadata_file = plugin_dir.join(".metadata.json");

    let contents = fs::read_to_string(metadata_file).await?;

    let rl_plugin = serde_json::from_str(&contents)?;

    Ok(rl_plugin)
}

pub fn parse_target(target: &str) -> Result<(String, Option<String>), anyhow::Error> {
    let (name, git_ref) = if let Some(x) = target.split_once('@') {
        (normalize_plugin_name(x.0), Some(x.1.to_owned()))
    } else {
        (normalize_plugin_name(target), None)
    };
    if name.contains('/') {
        return Err(
            RecklessError::new(RecklessErrorCode::InvalidParams, "invalid plugin name").into(),
        );
    }
    let name = if let Some((base, extension)) = name.split_once('.') {
        if extension.contains('.') {
            return Err(RecklessError::new(
                RecklessErrorCode::InvalidParams,
                "invalid plugin name, too many `.`",
            )
            .into());
        }
        // We don't want file extensions in the name but we also had plugin names
        // like go-lnmetrics.reporter
        if extension.len() > 4 {
            name
        } else {
            base.to_owned()
        }
    } else {
        name
    };
    Ok((name, git_ref))
}

pub fn validate_path(input: &str) -> Result<PathBuf, anyhow::Error> {
    let path = PathBuf::from(input);

    if !path.exists() {
        return Err(anyhow!("path does not exist"));
    }

    path.canonicalize()
        .map_err(|e| anyhow!("invalid path: {e}"))?;

    Ok(path)
}

pub async fn parse_install_target(
    logger: &mut RecklessLogger<'_>,
    target: &str,
    search_results: &mut HashMap<String, RecklessPlugin>,
    reckless_dir: &Path,
) -> Result<(String, Option<String>), anyhow::Error> {
    let (name, git_ref) = match parse_target(target) {
        Ok(o) => o,
        Err(e1) => match validate_path(target.trim()) {
            Ok(local_path) => {
                let plugin_name = local_path
                    .file_name()
                    .ok_or_else(|| {
                        anyhow!("local_dir has no final component: {}", local_path.display())
                    })?
                    .to_str()
                    .ok_or_else(|| anyhow!("not a valid path: {}", local_path.display()))?
                    .to_owned();

                let rl_manifest = read_reckless_manifest(&local_path).await?;
                let mut rl_manifest = rl_manifest.unwrap_or_default();
                let installer = detect_installer(&local_path, &mut rl_manifest).await?;

                let plugin_origin = PluginOrigin::new(local_path.to_str().ok_or_else(|| {
                    anyhow!("path contains invalid utf-8: {}", local_path.display())
                })?)?;
                search_results.insert(
                    plugin_name.clone(),
                    RecklessPlugin::new(
                        plugin_origin,
                        local_path.clone(),
                        local_path,
                        plugin_name.clone(),
                        reckless_dir,
                        installer,
                        rl_manifest,
                    ),
                );
                (plugin_name, None)
            }
            Err(e2) => {
                logger.log(&e1.to_string(), LogLevel::UNUSUAL).await?;
                logger.log(&e2.to_string(), LogLevel::UNUSUAL).await?;
                return Err(RecklessError::new(
                    RecklessErrorCode::InvalidParams,
                    "neither a valid target or path",
                )
                .into());
            }
        },
    };
    Ok((name, git_ref))
}

pub async fn read_sources_file(
    plugin: &Plugin<PluginState>,
) -> Result<(Vec<PluginOrigin>, PathBuf), anyhow::Error> {
    if !plugin.state().reckless_dir.exists() {
        fs::create_dir_all(&plugin.state().reckless_dir).await?;
    }

    let source_file = plugin.state().reckless_dir.join(".sources");

    if !source_file.exists() {
        fs::write(&source_file, format!("{DEFAULT_REPO}\n")).await?;
    }

    let contents = fs::read_to_string(&source_file).await?;

    let mut sources: Vec<PluginOrigin> = Vec::new();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let origin = PluginOrigin::new(line)?;
        if !sources.contains(&origin) {
            sources.push(origin);
        }
    }

    Ok((sources, source_file))
}

async fn find_entryfile(path: &Path, plugin_name: &str) -> Result<PathBuf, anyhow::Error> {
    if !path.exists() {
        return Err(anyhow!("{} not found", path.display()));
    }

    let mut entries = fs::read_dir(&path).await?;

    let guesses = vec![format!("{plugin_name}.py"), format!("{plugin_name}.js")];

    let mut python_candidates = Vec::new();
    let mut js_candidates = Vec::new();

    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if file_type.is_dir() {
            continue;
        }
        if let Some(file_name) = entry.file_name().to_str() {
            if normalized_eq(file_name, plugin_name) {
                return Ok(PathBuf::from_str(file_name)?);
            }

            for guess in &guesses {
                if normalized_eq(file_name, guess) {
                    return Ok(PathBuf::from_str(file_name)?);
                }
            }

            if file_name.starts_with("test") {
                continue;
            }

            let fn_path = Path::new(file_name);
            if fn_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
            {
                python_candidates.push(file_name.to_owned());
            } else if fn_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
            {
                js_candidates.push(file_name.to_owned());
            }
        }
    }

    if !python_candidates.is_empty() {
        for file in &python_candidates {
            let file_path = path.join(file);
            let content = fs::read_to_string(&file_path).await?;
            if content.contains("plugin.run()") {
                return Ok(PathBuf::from_str(file)?);
            }
        }
    }

    if js_candidates.len() == 1 {
        return Ok(PathBuf::from_str(js_candidates.first().unwrap())?);
    }

    if js_candidates.is_empty() && python_candidates.len() == 1 {
        return Ok(PathBuf::from_str(python_candidates.first().unwrap())?);
    }

    Err(anyhow!(
        "{plugin_name} entryfile not found in {}",
        path.display()
    ))
}

pub async fn detect_installer(
    plugin_path: &Path,
    rl_manifest: &mut RecklessManifest,
) -> Result<Installer, anyhow::Error> {
    let info = detect_installer_info(plugin_path, rl_manifest).await?;
    if let Some(tool) = info.missing_tool {
        let msg = info
            .unavailable_reason
            .unwrap_or_else(|| format!("required build tool `{tool}` not found"));
        return Err(RecklessError::new(RecklessErrorCode::MissingBuildTool, msg)
            .with_detail("tool", tool)
            .into());
    }
    Ok(info.installer)
}

pub async fn detect_installer_info(
    plugin_path: &Path,
    rl_manifest: &mut RecklessManifest,
) -> Result<DetectedInstaller, anyhow::Error> {
    let mut entries = fs::read_dir(plugin_path).await?;
    let mut files = Vec::new();

    while let Some(entry) = entries.next_entry().await? {
        if let Ok(name) = entry.file_name().into_string() {
            files.push(name);
        }
    }

    let has = |name: &str| files.iter().find(|f| normalized_eq(f, name));

    let plugin_name = plugin_path
        .file_name()
        .ok_or_else(|| anyhow!("no filename"))?
        .to_str()
        .ok_or_else(|| anyhow!("not a valid path"))?;

    let ok_available = |installer: Installer| DetectedInstaller {
        installer,
        missing_tool: None,
        unavailable_reason: None,
    };
    let ok_missing = |installer: Installer, tool: &str, reason: &str| DetectedInstaller {
        installer,
        missing_tool: Some(tool.to_owned()),
        unavailable_reason: Some(reason.to_owned()),
    };

    if rl_manifest.install_cmd.as_ref().is_some() && rl_manifest.entrypoint.as_ref().is_some() {
        return Ok(ok_available(Installer::Custom));
    }

    let entry_file = if let Some(et) = &rl_manifest.entrypoint {
        Some(et.clone())
    } else {
        find_entryfile(plugin_path, plugin_name).await.ok()
    };

    if let Some(ef) = &entry_file {
        rl_manifest.entrypoint = Some(ef.clone());
    }

    if has("Cargo.toml").is_some() {
        if entry_file.is_none() {
            rl_manifest.entrypoint = Some(PathBuf::from_str(plugin_name)?);
        }
        if which("cargo").is_ok() {
            return Ok(ok_available(Installer::Rust));
        }
        return Ok(ok_missing(
            Installer::Rust,
            "cargo",
            "rust plugin requires cargo",
        ));
    }

    if has("go.mod").is_some() {
        if entry_file.is_none() {
            rl_manifest.entrypoint = Some(PathBuf::from_str(plugin_name)?);
        }
        if which("go").is_ok() {
            return Ok(ok_available(Installer::Go));
        }
        return Ok(ok_missing(Installer::Go, "go", "go plugin requires go"));
    }

    let entry_is_python = entry_file.as_ref().is_some_and(|ef| {
        Path::new(ef)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    });

    if has("package.json").is_some() && !entry_is_python {
        if entry_file.is_none() {
            return Err(anyhow!("node plugin entrypoint not found"));
        }
        if which("npm").is_ok() {
            return Ok(ok_available(Installer::Nodejs));
        }
        return Ok(ok_missing(
            Installer::Nodejs,
            "npm",
            "node plugin requires npm",
        ));
    }

    let actual_python_entry =
        plugin_path.join(entry_file.ok_or_else(|| anyhow!("entryfile not found"))?);

    if !actual_python_entry.exists() {
        return Err(anyhow!("entry file not found"));
    }

    if !actual_python_entry
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
    {
        return Err(anyhow!("python entry file must end with .py"));
    }

    if has_uv_shebang(plugin_path.join(actual_python_entry)).await? {
        if which("uv").is_ok() {
            return Ok(ok_available(Installer::PythonUvShebang));
        }
        return Ok(ok_missing(
            Installer::PythonUvShebang,
            "uv",
            "python plugin uses uv shebang but uv not found",
        ));
    }

    if has("uv.lock").is_some() {
        if which("uv").is_ok() {
            return Ok(ok_available(Installer::PythonUv));
        }
        return Ok(ok_missing(
            Installer::PythonUv,
            "uv",
            "python plugin uses uv but uv not found",
        ));
    }

    if has("poetry.lock").is_some() {
        if which("poetry").is_ok() {
            return Ok(ok_available(Installer::PoetryVenv));
        }
        return Ok(ok_missing(
            Installer::PoetryVenv,
            "poetry",
            "python plugin uses poetry but poetry not found",
        ));
    }

    if has("pyproject.toml").is_some() {
        if which("pip").is_ok() {
            return Ok(ok_available(Installer::PyprojectViaPip));
        }
        return Ok(ok_missing(
            Installer::PyprojectViaPip,
            "pip",
            "python pyproject.toml detected but no pip found",
        ));
    }

    if has("requirements.txt").is_some() {
        if which("uv").is_ok() {
            return Ok(ok_available(Installer::PythonUvLegacy));
        }
        if which("pip").is_ok() {
            return Ok(ok_available(Installer::Python));
        }
        return Ok(ok_missing(
            Installer::Python,
            "pip",
            "python requirements.txt detected but no pip found",
        ));
    }

    Err(RecklessError::new(
        RecklessErrorCode::NotInstallable,
        "plugin language could not be detected or is unsupported",
    )
    .into())
}

async fn has_uv_shebang(path: PathBuf) -> Result<bool, anyhow::Error> {
    let file = fs::File::open(path).await?;
    let mut reader = BufReader::new(file);

    let mut line = String::new();

    loop {
        line.clear();

        let bytes_read = reader.read_line(&mut line).await?;

        if bytes_read == 0 {
            return Ok(false);
        }

        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        if !trimmed.starts_with("#!") {
            return Ok(false);
        }

        let shebang = &trimmed[2..];

        let has_uv = shebang.split_whitespace().any(|part| part == "uv");

        return Ok(has_uv);
    }
}

pub fn create_symlink(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if meta.is_dir() {
            std::fs::remove_dir_all(dst)?;
        } else {
            std::fs::remove_file(dst)?;
        }
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
    }

    #[cfg(windows)]
    {
        use std::fs as stdfs;
        use std::os::windows::fs;

        let metadata = stdfs::metadata(src);

        match metadata {
            Ok(m) if m.is_dir() => fs::symlink_dir(src, dst),
            _ => fs::symlink_file(src, dst),
        }
    }
}

pub fn normalize_plugin_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

pub fn normalized_eq(a: &str, b: &str) -> bool {
    a.replace('-', "_").eq(&b.replace('-', "_"))
}

fn uncomment_config_line(line: &str) -> &str {
    line.trim_start_matches('#').trim_start()
}

pub async fn update_config_file(
    path: &Path,
    plugin_line: &str,
    removing: bool,
    option_lines: &mut Vec<(String, String)>,
    remove_options: &mut HashSet<String>,
    old_options: &mut Vec<(String, Option<String>)>,
) -> anyhow::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }

    let contents = fs::read_to_string(path).await?;
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();

    let mut changed = false;
    let mut plugin_enabled = false;

    for line in &mut lines {
        let uncommented_line = uncomment_config_line(line);

        if uncommented_line == plugin_line {
            if removing && !line.starts_with('#') {
                *line = format!("#{uncommented_line}");
                changed = true;
            } else if !removing && line.starts_with('#') {
                plugin_line.clone_into(line);
                changed = true;
            }

            plugin_enabled = true;

            continue;
        }

        let (line_name, line_value) = parse_key_val(uncommented_line).unwrap();

        if let Some(pos) = option_lines.iter().position(|(name, _)| line_name.eq(name)) {
            let (name, expected) = option_lines[pos].clone();

            if *line != expected {
                *line = expected;
                changed = true;
            }

            // remove ONLY this occurrence (supports multi)
            option_lines.remove(pos);
            remove_options.insert(name);
            continue;
        }

        for name in remove_options.iter() {
            if line_name.eq(name) && !line.starts_with('#') {
                *line = format!("#{uncommented_line}");
                changed = true;
                old_options.push((line_name, line_value));
                break;
            }
        }
    }

    if changed {
        fs::write(path, format!("{}\n", lines.join("\n"))).await?;
    }

    Ok(plugin_enabled)
}

async fn read_reckless_manifest(source: &Path) -> Result<Option<RecklessManifest>, anyhow::Error> {
    let manifest_path = source.join("manifest.json");

    if manifest_path.exists() {
        let contents = fs::read_to_string(&manifest_path).await?;
        Ok(serde_json::from_str(&contents)?)
    } else {
        Ok(None)
    }
}

pub async fn cln_list_plugin_entries(
    plugin: Plugin<PluginState>,
) -> Result<Vec<PluginPlugins>, anyhow::Error> {
    let mut rpc = plugin.state().rpc.lock().await;
    let plugins = rpc
        .call_typed(&PluginRequest {
            directory: None,
            plugin: None,
            options: None,
            subcommand: PluginSubcommand::LIST,
        })
        .await?;

    plugins
        .plugins
        .ok_or_else(|| anyhow!("empty plugin list response"))
}

pub async fn cln_list_plugins(
    plugin: Plugin<PluginState>,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<String>, anyhow::Error> {
    let plugins = cln_list_plugin_entries(plugin).await?;
    let mut plugin_names = Vec::new();

    for plugin in plugins {
        let Some(name) = Path::new(&plugin.name).file_name() else {
            let line = format!("plugin entry path has no filename: {}", plugin.name);
            logger.log(&line, LogLevel::UNUSUAL).await?;
            continue;
        };
        plugin_names.push(name.to_string_lossy().to_string());
    }

    Ok(plugin_names)
}

pub fn matching_running_plugins(
    running_plugins: &[PluginPlugins],
    plugin_dir: &Path,
    entry_path: Option<&Path>,
) -> Vec<PluginPlugins> {
    let canon_dir = std::fs::canonicalize(plugin_dir).ok();
    let canon_entry = entry_path.and_then(|p| std::fs::canonicalize(p).ok());

    running_plugins
        .iter()
        .filter(|p| {
            let path = Path::new(&p.name);
            entry_path.is_some_and(|ep| path == ep)
                || canon_entry.as_deref().is_some_and(|ep| path == ep)
                || path.starts_with(plugin_dir)
                || canon_dir
                    .as_deref()
                    .is_some_and(|dir| path.starts_with(dir))
        })
        .cloned()
        .collect()
}

pub async fn cln_start_plugin(
    plugin: Plugin<PluginState>,
    plugin_name: &str,
    plugin_entry: &Path,
    options: Vec<(String, Option<String>)>,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    let options_str = options
        .iter()
        .map(|(k, v)| match v {
            Some(v) => format!("{k}={v}"),
            None => k.clone(),
        })
        .collect::<Vec<_>>();
    let line = if options.is_empty() {
        format!("Starting {plugin_name}")
    } else {
        format!(
            "Starting {plugin_name} with options: {}",
            options_str.join(", ")
        )
    };
    logger.log(&line, LogLevel::INFO).await?;

    let mut rpc = plugin.state().rpc.lock().await;
    match rpc
        .call_typed(&PluginRequest {
            directory: None,
            plugin: Some(
                plugin_entry
                    .to_str()
                    .ok_or_else(|| anyhow!("plugin path invalid: {}", plugin_entry.display()))?
                    .to_string(),
            ),
            options: Some(options_str),
            subcommand: PluginSubcommand::START,
        })
        .await
    {
        Ok(_) => {
            let line = format!("{plugin_name} started");
            logger.log(&line, LogLevel::INFO).await?;
        }
        Err(e) => {
            return Err(RecklessError::new(
                RecklessErrorCode::StartFailed,
                format!("{plugin_name} failed to start: {}", e.message),
            )
            .into());
        }
    }

    Ok(())
}

pub async fn cln_stop_plugin(
    plugin: Plugin<PluginState>,
    plugin_name: &str,
    plugin_entry: &Path,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    let mut rpc = plugin.state().rpc.lock().await;

    match rpc
        .call_typed(&PluginRequest {
            directory: None,
            plugin: Some(
                plugin_entry
                    .to_str()
                    .ok_or_else(|| anyhow!("plugin path invalid: {}", plugin_entry.display()))?
                    .to_string(),
            ),
            options: None,
            subcommand: PluginSubcommand::STOP,
        })
        .await
    {
        Ok(_) => {
            let line = format!("{plugin_name} stopped");
            logger.log(&line, LogLevel::INFO).await?;
            Ok(())
        }
        Err(e) => {
            let line = format!("{plugin_name} NOT stopped: {e}");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            Err(anyhow!(line))
        }
    }
}

async fn collect_all_source_plugins(
    plugin: &Plugin<PluginState>,
    refresh: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<DiscoveredPlugin>, anyhow::Error> {
    let (sources, _source_file) = read_sources_file(plugin).await?;
    let mut urls: Vec<String> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();

    for source in sources {
        match source {
            PluginOrigin::Url(url) => urls.push(url),
            PluginOrigin::LocalPath(path) => paths.push(path),
        }
    }

    let mut all_discovered = Vec::new();

    for url_str in &urls {
        let url = Url::from_str(url_str)
            .map_err(|e| RecklessError::new(RecklessErrorCode::SourceError, e.to_string()))?;
        let repo_dir = init_plugin_repo(plugin, url.clone(), refresh, logger).await?;
        all_discovered.extend(
            find_plugin_locs(
                &plugin.state().reckless_dir,
                url.as_str().to_owned(),
                repo_dir,
                5,
                logger,
            )
            .await?,
        );
    }

    for path in paths {
        let origin = path
            .to_str()
            .ok_or_else(|| anyhow!("non-UTF-8 paths are not supported"))?
            .to_owned();
        all_discovered
            .extend(find_plugin_locs(&plugin.state().reckless_dir, origin, path, 3, logger).await?);
    }

    Ok(all_discovered)
}

fn normalized_contains(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .replace('-', "_")
        .contains(&needle.to_ascii_lowercase().replace('-', "_"))
}

fn enclosing_git_repo(plugin_path: &Path, repo_path: &Path) -> PathBuf {
    let mut cur = plugin_path;
    loop {
        if cur.join(".git").exists() {
            return cur.to_path_buf();
        }
        if cur == repo_path {
            break;
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    repo_path.to_path_buf()
}

pub async fn list_plugin_tags(
    plugin_path: &Path,
    repo_path: &Path,
    cache: &mut HashMap<PathBuf, Vec<String>>,
) -> Vec<String> {
    let git_root = enclosing_git_repo(plugin_path, repo_path);
    if let Some(cached) = cache.get(&git_root) {
        return cached.clone();
    }

    let tags = match Command::new("git")
        .args(["tag", "--sort=-version:refname"])
        .current_dir(&git_root)
        .output()
        .await
    {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    };

    cache.insert(git_root, tags.clone());
    tags
}

pub async fn list_available_plugins(
    plugin: &Plugin<PluginState>,
    search_name: Option<String>,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<DiscoveredPlugin>, anyhow::Error> {
    let mut discovered = collect_all_source_plugins(plugin, false, logger).await?;
    discovered.sort_by(|a, b| {
        a.plugin.name().cmp(b.plugin.name()).then_with(|| {
            a.plugin
                .origin()
                .to_string()
                .cmp(&b.plugin.origin().to_string())
        })
    });

    let Some(search) = search_name else {
        return Ok(discovered);
    };

    let matches: Vec<DiscoveredPlugin> = discovered
        .into_iter()
        .filter(|entry| normalized_contains(entry.plugin.name(), &search))
        .collect();

    if matches.is_empty() {
        logger
            .log("Search exhausted all sources", LogLevel::INFO)
            .await?;
    } else {
        let header = format!("Plugins matching '{search}':");
        logger.log(&header, LogLevel::INFO).await?;
        for entry in &matches {
            let line = format!("  {} ({})", entry.plugin.name(), entry.plugin.origin());
            logger.log(&line, LogLevel::INFO).await?;
        }
    }

    Ok(matches)
}

pub async fn search_sources(
    plugin: &Plugin<PluginState>,
    search_name: Option<String>,
    logger: &mut RecklessLogger<'_>,
) -> Result<HashMap<String, RecklessPlugin>, anyhow::Error> {
    Ok(search_sources_detailed(plugin, search_name, logger)
        .await?
        .plugins)
}

pub async fn search_sources_detailed(
    plugin: &Plugin<PluginState>,
    search_name: Option<String>,
    logger: &mut RecklessLogger<'_>,
) -> Result<SourceSearchResult, anyhow::Error> {
    let discovered = collect_all_source_plugins(plugin, true, logger).await?;
    let mut rl_plugins = HashMap::new();
    let mut missing_tools = HashMap::new();

    for entry in discovered {
        let name = entry.plugin.name().to_owned();
        if let Some(tool) = entry.missing_tool {
            let msg = entry
                .unavailable_reason
                .unwrap_or_else(|| format!("required build tool `{tool}` not found"));
            missing_tools.insert(
                name,
                RecklessError::new(RecklessErrorCode::MissingBuildTool, msg)
                    .with_detail("tool", tool),
            );
        } else {
            rl_plugins.insert(name, entry.plugin);
        }
    }

    let mut exact_matches = HashMap::new();

    let mut found_match = false;
    for (plugin_name, rl_plugin) in &rl_plugins {
        if search_name
            .as_ref()
            .is_some_and(|search| plugin_name.to_lowercase().contains(&search.to_lowercase()))
        {
            if !found_match {
                let line = format!("Plugins matching '{}':", search_name.as_ref().unwrap());
                logger.log(&line, LogLevel::INFO).await?;
            }
            let line = format!("  {plugin_name} ({})", rl_plugin.origin());
            logger.log(&line, LogLevel::INFO).await?;
            found_match = true;
        }
    }

    for (plugin_name, rl_plugin) in rl_plugins {
        if search_name
            .as_ref()
            .is_none_or(|search| normalized_eq(&plugin_name.to_lowercase(), &search.to_lowercase()))
        {
            let line = format!("found {plugin_name} in source: {}", rl_plugin.origin());
            logger.log(&line, LogLevel::INFO).await?;

            exact_matches.insert(plugin_name, rl_plugin);
            found_match = true;
        }
    }

    if !found_match {
        let line = "Search exhausted all sources";
        logger.log(line, LogLevel::INFO).await?;
    }

    Ok(SourceSearchResult {
        plugins: exact_matches,
        missing_tools,
    })
}

pub async fn add_plugin_to_config(
    plugin: Plugin<PluginState>,
    path: PathBuf,
    options: Vec<(String, Option<options::Value>)>,
    manifest: GetManifestResponse,
) -> Result<(), anyhow::Error> {
    include_reckless_config(plugin.clone()).await?;

    let plugin_line = format!("plugin={}", path.display());

    let mut option_lines: Vec<(String, String)> = format_parsed_options(&options)?
        .into_iter()
        .map(|(name, value_str)| {
            let line = match value_str {
                Some(v_str) => format!("{name}={v_str}"),
                None => name.clone(),
            };
            (name, line)
        })
        .collect();

    let mut remove_options: HashSet<_> = manifest
        .options
        .into_iter()
        .map(|o| o.name)
        .filter(|name| !option_lines.iter().any(|(n, _)| n == name))
        .collect();

    let mut old_options: Vec<(String, Option<String>)> = Vec::new();

    let mut plugin_enabled = false;

    for config in plugin.state().get_cln_configs() {
        plugin_enabled |= update_config_file(
            config,
            &plugin_line,
            false,
            &mut option_lines,
            &mut remove_options,
            &mut old_options,
        )
        .await?;
    }

    if !plugin.state().reckless_conf.exists() {
        fs::write(&plugin.state().reckless_conf, RECKLESS_CONFIG_HEADER).await?;
    }

    plugin_enabled |= update_config_file(
        &plugin.state().reckless_conf,
        &plugin_line,
        false,
        &mut option_lines,
        &mut remove_options,
        &mut old_options,
    )
    .await?;

    let mut file = OpenOptions::new()
        .append(true)
        .open(&plugin.state().reckless_conf)
        .await?;

    if !plugin_enabled {
        file.write_all(format!("{plugin_line}\n").as_bytes())
            .await?;
    }

    for (_name, line) in option_lines {
        file.write_all(format!("{line}\n").as_bytes()).await?;
    }

    Ok(())
}

pub async fn remove_plugin_from_config(
    plugin: Plugin<PluginState>,
    plugin_entry: PathBuf,
    mut remove_options: HashSet<String>,
) -> Result<Vec<(String, Option<String>)>, anyhow::Error> {
    include_reckless_config(plugin.clone()).await?;

    let plugin_line = format!("plugin={}", plugin_entry.display());

    let mut option_lines: Vec<(String, String)> = Vec::new();

    let mut old_options: Vec<(String, Option<String>)> = Vec::new();

    for config in &plugin.state().get_cln_configs() {
        update_config_file(
            config,
            &plugin_line,
            true,
            &mut option_lines,
            &mut remove_options,
            &mut old_options,
        )
        .await?;
    }

    if !plugin.state().reckless_conf.exists() {
        fs::write(&plugin.state().reckless_conf, RECKLESS_CONFIG_HEADER).await?;
    }

    update_config_file(
        &plugin.state().reckless_conf,
        &plugin_line,
        true,
        &mut option_lines,
        &mut remove_options,
        &mut old_options,
    )
    .await?;

    Ok(old_options)
}

fn line_matches_plugin(
    uncommented_line: &str,
    plugin_dir: &Path,
    canonical_plugin_dir: Option<&Path>,
    entry_path: Option<&Path>,
    canonical_entry_path: Option<&Path>,
) -> bool {
    let Some(val) = uncommented_line.strip_prefix("plugin=") else {
        return false;
    };
    let val_path = Path::new(val.trim());
    entry_path.is_some_and(|ep| val_path == ep)
        || canonical_entry_path.is_some_and(|ep| val_path == ep)
        || val_path.starts_with(plugin_dir)
        || canonical_plugin_dir.is_some_and(|dir| val_path.starts_with(dir))
}

async fn purge_config_file(
    path: &Path,
    plugin_dir: &Path,
    canonical_plugin_dir: Option<&Path>,
    entry_path: Option<&Path>,
    canonical_entry_path: Option<&Path>,
    option_names: &HashSet<String>,
) -> Result<bool, anyhow::Error> {
    if !path.exists() {
        return Ok(false);
    }

    let contents = fs::read_to_string(path).await?;
    let mut kept = Vec::new();
    let mut changed = false;

    for line in contents.lines() {
        let uncommented = uncomment_config_line(line).trim_end();
        if line_matches_plugin(
            uncommented,
            plugin_dir,
            canonical_plugin_dir,
            entry_path,
            canonical_entry_path,
        ) {
            changed = true;
            continue;
        }
        if !option_names.is_empty() {
            let (line_name, _) = parse_key_val(uncommented).unwrap();
            if option_names.contains(&line_name) {
                changed = true;
                continue;
            }
        }
        kept.push(line);
    }

    if changed {
        let out = if kept.is_empty() {
            String::new()
        } else {
            format!("{}\n", kept.join("\n"))
        };
        fs::write(path, out).await?;
    }

    Ok(changed)
}

async fn comment_out_plugin_in_config_file(
    path: &Path,
    plugin_dir: &Path,
    canonical_plugin_dir: Option<&Path>,
    entry_path: Option<&Path>,
    canonical_entry_path: Option<&Path>,
    option_names: &HashSet<String>,
) -> Result<bool, anyhow::Error> {
    if !path.exists() {
        return Ok(false);
    }

    let contents = fs::read_to_string(path).await?;
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
    let mut changed = false;

    for line in &mut lines {
        if line.starts_with('#') {
            continue;
        }
        let uncommented = uncomment_config_line(line).trim_end();
        let is_plugin = line_matches_plugin(
            uncommented,
            plugin_dir,
            canonical_plugin_dir,
            entry_path,
            canonical_entry_path,
        );
        let is_option = !option_names.is_empty()
            && option_names.contains(&parse_key_val(uncommented).unwrap().0);
        if is_plugin || is_option {
            *line = format!("#{uncommented}");
            changed = true;
        }
    }

    if changed {
        fs::write(path, format!("{}\n", lines.join("\n"))).await?;
    }

    Ok(changed)
}

pub async fn purge_plugin_from_config(
    plugin: &Plugin<PluginState>,
    plugin_dir: &Path,
    entry_path: Option<&Path>,
    option_names: &HashSet<String>,
) -> Result<bool, anyhow::Error> {
    let canonical_plugin_dir = std::fs::canonicalize(plugin_dir).ok();
    let canonical_entry_path = entry_path.and_then(|p| std::fs::canonicalize(p).ok());

    let mut found = false;

    for config in plugin.state().get_cln_configs() {
        found |= comment_out_plugin_in_config_file(
            config,
            plugin_dir,
            canonical_plugin_dir.as_deref(),
            entry_path,
            canonical_entry_path.as_deref(),
            option_names,
        )
        .await?;
    }

    found |= purge_config_file(
        &plugin.state().reckless_conf,
        plugin_dir,
        canonical_plugin_dir.as_deref(),
        entry_path,
        canonical_entry_path.as_deref(),
        option_names,
    )
    .await?;

    Ok(found)
}

async fn config_file_enables_plugin(path: &Path, plugin_line: &str) -> Result<bool, anyhow::Error> {
    if !path.exists() {
        return Ok(false);
    }

    let contents = fs::read_to_string(path).await?;
    Ok(contents.lines().any(|line| line.trim() == plugin_line))
}

pub async fn is_plugin_enabled_in_config(
    plugin: &Plugin<PluginState>,
    entry_path: &Path,
) -> Result<bool, anyhow::Error> {
    let plugin_line = format!("plugin={}", entry_path.display());

    let mut configs = plugin.state().get_cln_configs();
    configs.push(&plugin.state().reckless_conf);

    for config in configs {
        if config_file_enables_plugin(config, &plugin_line).await? {
            return Ok(true);
        }
    }

    Ok(false)
}

pub async fn read_active_config_lines(
    plugin: &Plugin<PluginState>,
) -> Result<Vec<String>, anyhow::Error> {
    let mut configs = plugin.state().get_cln_configs();
    configs.push(&plugin.state().reckless_conf);

    let mut active_lines = Vec::new();
    for config in configs {
        if !config.exists() {
            continue;
        }
        let contents = fs::read_to_string(config).await?;
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            active_lines.push(trimmed.to_owned());
        }
    }

    Ok(active_lines)
}

pub fn active_lines_enable_plugin(
    active_lines: &[String],
    plugin_dir: &Path,
    entry_path: Option<&Path>,
) -> bool {
    let canonical_plugin_dir = std::fs::canonicalize(plugin_dir).ok();
    let canonical_entry_path = entry_path.and_then(|p| std::fs::canonicalize(p).ok());
    active_lines.iter().any(|line| {
        line_matches_plugin(
            line,
            plugin_dir,
            canonical_plugin_dir.as_deref(),
            entry_path,
            canonical_entry_path.as_deref(),
        )
    })
}

pub fn active_lines_plugin_options(
    active_lines: &[String],
    known_options: &[String],
) -> Vec<InstalledOption> {
    if known_options.is_empty() {
        return Vec::new();
    }
    let known: HashSet<&str> = known_options.iter().map(String::as_str).collect();
    let mut options = Vec::new();
    for line in active_lines {
        let (name, value) = parse_key_val(line).unwrap();
        if known.contains(name.as_str()) {
            options.push(InstalledOption { name, value });
        }
    }
    options
}

pub async fn read_plugin_active_options(
    plugin: &Plugin<PluginState>,
    known_options: &[String],
) -> Result<Vec<(String, Option<String>)>, anyhow::Error> {
    let active_lines = read_active_config_lines(plugin).await?;
    Ok(active_lines_plugin_options(&active_lines, known_options)
        .into_iter()
        .map(|opt| (opt.name, opt.value))
        .collect())
}

async fn include_reckless_config(plugin: Plugin<PluginState>) -> Result<(), anyhow::Error> {
    let rl_conf_path_str = plugin
        .state()
        .reckless_conf
        .to_str()
        .ok_or_else(|| anyhow!("path to reckless config contains invalid utf-8"))?;

    if !plugin.state().cln_conf.exists() {
        fs::write(
            &plugin.state().cln_conf,
            format!("# This config was autopopulated by reckless\n\ninclude {rl_conf_path_str}\n"),
        )
        .await?;
        return Ok(());
    }

    let contents = fs::read_to_string(&plugin.state().cln_conf).await?;
    let lines = contents.lines().collect::<Vec<&str>>();

    let include_line = format!("include {rl_conf_path_str}");

    for line in lines {
        if line.trim() == include_line {
            return Ok(());
        }
    }

    let mut file_handle = OpenOptions::new()
        .append(true)
        .open(&plugin.state().cln_conf)
        .await?;

    file_handle
        .write_all(format!("\ninclude {rl_conf_path_str}\n").as_bytes())
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, path::Path};

    use super::{
        InstalledOption, active_lines_enable_plugin, active_lines_plugin_options,
        comment_out_plugin_in_config_file, config_file_enables_plugin, merge_options,
        options_match, purge_config_file, update_config_file,
    };

    // when disabling a plugin (e.g. during `reckless update`),
    // the option lines that were found in the config file must be reported back
    // under their *clean* name. They are later fed into `parse_options`, which
    // looks the option up by exact name, so a `#`-prefixed key is never found
    // and the plugin silently stays disabled after an update.
    #[tokio::test]
    async fn update_config_file_remove_returns_clean_old_option_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("config");
        let plugin_line = "plugin=/data/foo/foo";
        tokio::fs::write(&conf, format!("{plugin_line}\nrequired-opt=foo\n"))
            .await
            .unwrap();

        let mut option_lines: Vec<(String, String)> = Vec::new();
        let mut remove_options = HashSet::from(["required-opt".to_string()]);
        let mut old_options: Vec<(String, Option<String>)> = Vec::new();

        let enabled = update_config_file(
            &conf,
            plugin_line,
            /* removing = */ true,
            &mut option_lines,
            &mut remove_options,
            &mut old_options,
        )
        .await
        .unwrap();

        assert!(enabled);
        assert_eq!(
            old_options,
            vec![("required-opt".to_string(), Some("foo".to_string()))],
            "old option key must not be `#`-prefixed, \
             `parse_options` looks it up by exact name and will fail to find it"
        );
    }

    // adding a plugin option must only replace config lines
    // that belong to that option, never an unrelated line that merely shares
    // a name prefix with it (e.g. plugin option `fee` vs config `fee-per-satoshi`).
    #[tokio::test]
    async fn update_config_file_add_does_not_clobber_unrelated_prefix_config() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("config");
        let plugin_line = "plugin=/data/foo/foo";
        // `fee-per-satoshi` is unrelated to the plugin's `fee` option.
        tokio::fs::write(&conf, "fee-per-satoshi=1000\n")
            .await
            .unwrap();

        let mut option_lines = vec![("fee".to_string(), "fee=6".to_string())];
        let mut remove_options = HashSet::new();
        let mut old_options = Vec::new();

        update_config_file(
            &conf,
            plugin_line,
            /* removing = */ false,
            &mut option_lines,
            &mut remove_options,
            &mut old_options,
        )
        .await
        .unwrap();

        let contents = tokio::fs::read_to_string(&conf).await.unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert!(
            lines.contains(&"fee-per-satoshi=1000"),
            "unrelated config line was overwritten by the `fee` option:\n{contents}"
        );
        assert!(
            !lines.contains(&"fee=6"),
            "plugin option `fee` was set:\n{contents}"
        );
    }

    // disabling a plugin must only comment out config lines
    // that belong to its options, never an unrelated line that merely shares
    // a name prefix with one of them.
    #[tokio::test]
    async fn update_config_file_remove_does_not_comment_unrelated_prefix_config() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("config");
        let plugin_line = "plugin=/data/foo/foo";
        tokio::fs::write(
            &conf,
            format!("{plugin_line}\nfee=100\nfee-per-satoshi=1000\n"),
        )
        .await
        .unwrap();

        let mut option_lines: Vec<(String, String)> = Vec::new();
        let mut remove_options = HashSet::from(["fee".to_string()]);
        let mut old_options = Vec::new();

        update_config_file(
            &conf,
            plugin_line,
            /* removing = */ true,
            &mut option_lines,
            &mut remove_options,
            &mut old_options,
        )
        .await
        .unwrap();

        let contents = tokio::fs::read_to_string(&conf).await.unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert!(
            lines.contains(&"#fee=100"),
            "plugin option `fee` should be commented out:\n{contents}"
        );
        assert!(
            !lines.contains(&"#fee-per-satoshi=1000"),
            "unrelated config line must not be commented out:\n{contents}"
        );
        assert!(
            lines.contains(&"fee-per-satoshi=1000"),
            "unrelated config line must not be commented out:\n{contents}"
        );
    }

    #[tokio::test]
    async fn config_file_enables_plugin_ignores_commented_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("config");
        let plugin_line = "plugin=/data/foo/foo.py";

        assert!(
            !config_file_enables_plugin(&conf, plugin_line)
                .await
                .unwrap()
        );

        tokio::fs::write(&conf, format!("#{plugin_line}\n"))
            .await
            .unwrap();
        assert!(
            !config_file_enables_plugin(&conf, plugin_line)
                .await
                .unwrap()
        );

        tokio::fs::write(&conf, format!("{plugin_line}\n"))
            .await
            .unwrap();
        assert!(
            config_file_enables_plugin(&conf, plugin_line)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn purge_config_file_removes_active_and_commented_plugin_and_options() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("regtest-reckless.conf");
        tokio::fs::write(
            &conf,
            "# header\n\
             #plugin=/data/reckless/foo/foo.py\n\
             #required-opt=bar\n\
             plugin=/data/reckless/foo2/foo2.py\n\
             required-opt-other=keep\n",
        )
        .await
        .unwrap();

        let opts = HashSet::from(["required-opt".to_string()]);
        let removed = purge_config_file(
            &conf,
            Path::new("/data/reckless/foo"),
            None,
            None,
            None,
            &opts,
        )
        .await
        .unwrap();

        assert!(removed);
        let contents = tokio::fs::read_to_string(&conf).await.unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines,
            vec![
                "# header",
                "plugin=/data/reckless/foo2/foo2.py",
                "required-opt-other=keep",
            ]
        );
    }

    #[tokio::test]
    async fn comment_out_plugin_in_config_file_preserves_unrelated_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("config");
        tokio::fs::write(
            &conf,
            "plugin=/data/reckless/foo/foo.py\n\
             required-opt=bar\n\
             plugin=/data/reckless/foo2/foo2.py\n",
        )
        .await
        .unwrap();

        let opts = HashSet::from(["required-opt".to_string()]);
        let changed = comment_out_plugin_in_config_file(
            &conf,
            Path::new("/data/reckless/foo"),
            None,
            None,
            None,
            &opts,
        )
        .await
        .unwrap();

        assert!(changed);
        let contents = tokio::fs::read_to_string(&conf).await.unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines,
            vec![
                "#plugin=/data/reckless/foo/foo.py",
                "#required-opt=bar",
                "plugin=/data/reckless/foo2/foo2.py",
            ]
        );
    }

    #[test]
    fn active_lines_detect_enabled_and_options() {
        let active_lines = vec![
            "plugin=/data/reckless/foo/foo.py".to_owned(),
            "required-opt=bar".to_owned(),
            "flag-opt".to_owned(),
            "unrelated=1".to_owned(),
        ];

        assert!(active_lines_enable_plugin(
            &active_lines,
            Path::new("/data/reckless/foo"),
            Some(Path::new("/data/reckless/foo/foo.py")),
        ));
        assert!(!active_lines_enable_plugin(
            &active_lines,
            Path::new("/data/reckless/foo2"),
            Some(Path::new("/data/reckless/foo2/foo2.py")),
        ));

        let opts = active_lines_plugin_options(
            &active_lines,
            &[
                "required-opt".to_owned(),
                "flag-opt".to_owned(),
                "unset-opt".to_owned(),
            ],
        );
        assert_eq!(
            opts,
            vec![
                InstalledOption {
                    name: "required-opt".to_owned(),
                    value: Some("bar".to_owned()),
                },
                InstalledOption {
                    name: "flag-opt".to_owned(),
                    value: None,
                },
            ]
        );
    }

    #[test]
    fn merge_options_reuses_and_overrides_including_multi() {
        let base = vec![
            ("required-opt".to_owned(), Some("foo".to_owned())),
            ("int-opt".to_owned(), Some("10".to_owned())),
            ("flag-opt".to_owned(), None),
            ("multi-opt".to_owned(), Some("a".to_owned())),
            ("multi-opt".to_owned(), Some("b".to_owned())),
        ];

        assert!(options_match(&merge_options(&base, &[]), &base));

        let overrides = vec![
            ("int-opt".to_owned(), Some("9".to_owned())),
            ("multi-opt".to_owned(), Some("c".to_owned())),
        ];
        let merged = merge_options(&base, &overrides);
        assert!(options_match(
            &merged,
            &[
                ("required-opt".to_owned(), Some("foo".to_owned())),
                ("flag-opt".to_owned(), None),
                ("int-opt".to_owned(), Some("9".to_owned())),
                ("multi-opt".to_owned(), Some("c".to_owned())),
            ]
        ));
    }
}
