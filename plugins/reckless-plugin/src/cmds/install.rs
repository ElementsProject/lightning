use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;
use tokio::{fs, process::Command};

use crate::{
    cmds::enable::enable_plugin,
    error::{RecklessError, RecklessErrorCode, extract_reckless_error, rpc_error, to_rpc_error},
    installers::{
        install_custom_plugin, install_go_plugin, install_nodejs_plugin, install_poetry_plugin,
        install_python_plugin, install_rust_plugin, install_uv_legacy_plugin, install_uv_plugin,
        install_uv_shebang_plugin,
    },
    structs::{
        InstallArgs, InstallResponse, InstallResult, InstallStatus, Installer, PluginState,
        RecklessLogCommand, RecklessLogger, RecklessPlugin, UninstallResponse, UninstallResult,
    },
    util::{
        cln_list_plugin_entries, cln_stop_plugin, copy_dir_all, get_plugin_manifest,
        matching_running_plugins, parse_install_target, parse_target, purge_plugin_from_config,
        read_metadata, run_logged_command, search_sources_detailed, write_metadata,
    },
};

pub async fn handle_install(
    plugin: Plugin<PluginState>,
    install_args: InstallArgs,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Install, verbose);

    let mut search_results: HashMap<String, RecklessPlugin> = HashMap::new();
    let mut missing_tools: HashMap<String, RecklessError> = HashMap::new();

    let (plugin_name, git_ref) = match parse_install_target(
        &mut logger,
        &install_args.target,
        &mut search_results,
        &plugin.state().reckless_dir,
    )
    .await
    {
        Ok((pn, g)) => (pn, g),
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::InvalidParams, logger));
        }
    };
    logger.set_plugin_name(Some(plugin_name.clone()));

    if search_results.is_empty() {
        let detailed =
            match search_sources_detailed(&plugin, Some(plugin_name.clone()), &mut logger).await {
                Ok(o) => o,
                Err(e) => {
                    logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                    return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
                }
            };
        search_results = detailed.plugins;
        missing_tools = detailed.missing_tools;
    }
    let Some(rl_plugin) = search_results.get_mut(&plugin_name) else {
        if let Some(tool_err) = missing_tools.remove(&plugin_name) {
            logger.log(&tool_err.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(
                tool_err.into(),
                RecklessErrorCode::MissingBuildTool,
                logger,
            ));
        }
        let line = format!("{plugin_name} not found in any known sources");
        logger.log(&line, LogLevel::UNUSUAL).await?;
        return Err(rpc_error(RecklessErrorCode::PluginNotFound, line, logger));
    };

    if let Err(e) = pre_install_checks(rl_plugin, &plugin_name, git_ref.as_ref(), &mut logger).await
    {
        return Err(to_rpc_error(e, RecklessErrorCode::InvalidParams, logger));
    }

    let install_result = install(
        rl_plugin,
        git_ref.clone(),
        install_args.developer,
        &mut logger,
    )
    .await;

    match install_result {
        Ok(entrypoint) => {
            let line = format!(
                "{plugin_name} installed, entrypoint: {}",
                entrypoint.display()
            );
            logger.log(&line, LogLevel::DEBUG).await?;
        }
        Err(e) => {
            let line = format!("{plugin_name} install failed: {e}, uninstalling...");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            if let Some(deps) = &rl_plugin.manifest().dependencies {
                let line = format!(
                    "Make sure you have the following system dependencies installed: {}",
                    deps.join(", ")
                );
                logger.log(&line, LogLevel::UNUSUAL).await?;
            }
            if let Err(uninst_err) =
                uninstall(plugin.clone(), plugin_name.clone(), &mut logger).await
            {
                let line = format!("{plugin_name} uninstall failed: {uninst_err}");
                logger.log(&line, LogLevel::BROKEN).await?;
                return Err(to_rpc_error(
                    uninst_err,
                    RecklessErrorCode::UninstallFailed,
                    logger,
                ));
            }
            return Err(to_rpc_error(e, RecklessErrorCode::BuildFailed, logger));
        }
    }

    let mut install_result = InstallResult {
        plugin_name: plugin_name.clone(),
        status: InstallStatus::StartFailed,
        enabled: false,
        running: false,
        requires_restart: false,
        installed_commit: rl_plugin
            .metadata()
            .installed_commit()
            .map(std::borrow::ToOwned::to_owned),
        error: None,
        missing_options: None,
    };

    match enable_plugin(
        plugin.clone(),
        rl_plugin,
        install_args.options,
        false,
        &mut logger,
    )
    .await
    {
        Ok(outcome) => {
            install_result.enabled = true;
            install_result.running = outcome.running;
            install_result.requires_restart = outcome.requires_restart;
            install_result.status = if outcome.requires_restart {
                InstallStatus::RequiresRestart
            } else {
                InstallStatus::Enabled
            };
        }
        Err(e) => {
            let reason = e.to_string();
            if let Some(re) =
                extract_reckless_error(&e).filter(|re| re.kind == RecklessErrorCode::MissingOption)
            {
                let missing: Vec<String> = re
                    .details
                    .get("options")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .or_else(|| {
                        re.details
                            .get("option")
                            .and_then(|v| v.as_str())
                            .map(|opt| vec![opt.to_owned()])
                    })
                    .unwrap_or_default();

                install_result.status = InstallStatus::MissingOptions;
                install_result.error = Some(reason.clone());
                if !missing.is_empty() {
                    install_result.missing_options = Some(missing.clone());
                }
                let line = if missing.len() == 1 {
                    format!(
                        "{plugin_name} installed but not started: option `{}` is required",
                        missing[0]
                    )
                } else if !missing.is_empty() {
                    format!(
                        "{plugin_name} installed but not started: required options are missing: {}",
                        missing.join(", ")
                    )
                } else {
                    format!("{plugin_name} installed but not started: {reason}")
                };
                logger.log(&line, LogLevel::UNUSUAL).await?;
            } else {
                install_result.status = InstallStatus::StartFailed;
                install_result.error = Some(reason.clone());
                let line = if reason.starts_with(&plugin_name) {
                    reason
                } else {
                    format!("{plugin_name} failed to start: {reason}")
                };
                logger.log(&line, LogLevel::UNUSUAL).await?;
            }
        }
    }

    let response = InstallResponse::new(install_result, logger);

    Ok(json!(response))
}

async fn install(
    rl_plugin: &mut RecklessPlugin,
    git_ref: Option<String>,
    developer: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<PathBuf, anyhow::Error> {
    if !rl_plugin.origin_plugin_path().exists() {
        return Err(RecklessError::new(
            RecklessErrorCode::SourceError,
            format!(
                "origin path does not exist: {}",
                rl_plugin.origin_repo_path().display()
            ),
        )
        .into());
    }

    fs::create_dir_all(rl_plugin.path()).await?;

    if !rl_plugin.is_local_path() {
        let map_source_err = |e: anyhow::Error| -> anyhow::Error {
            RecklessError::new(RecklessErrorCode::SourceError, e.to_string()).into()
        };
        let mut command = Command::new("git");
        command
            .args(["pull", "--ff-only"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "sync", "--recursive"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "update", "--init", "--recursive"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["checkout", git_ref.as_deref().unwrap_or("HEAD")])
            .current_dir(rl_plugin.origin_plugin_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;
    }

    fs::create_dir_all(rl_plugin.source_path()).await?;
    copy_dir_all(
        rl_plugin.origin_plugin_path(),
        rl_plugin.source_path(),
        logger,
    )
    .await?;

    let entrypoint = match rl_plugin.installer() {
        Installer::PythonUv => install_uv_plugin(rl_plugin, logger, developer).await?,
        Installer::PythonUvShebang => install_uv_shebang_plugin(rl_plugin, logger).await?,
        Installer::PythonUvLegacy => install_uv_legacy_plugin(rl_plugin, logger).await?,
        Installer::PoetryVenv => install_poetry_plugin(rl_plugin, logger, developer).await?,
        Installer::PyprojectViaPip | Installer::Python => {
            install_python_plugin(rl_plugin, logger).await?
        }
        Installer::Nodejs => install_nodejs_plugin(rl_plugin, logger, developer).await?,
        Installer::Rust => install_rust_plugin(rl_plugin, logger, developer).await?,
        Installer::Go => install_go_plugin(rl_plugin, logger).await?,
        Installer::Custom => install_custom_plugin(rl_plugin, logger).await?,
    };

    if rl_plugin.is_local_path() {
        rl_plugin.metadata_mut().new_install(None, None);
    } else {
        let mut command = Command::new("git");
        command
            .args(["rev-parse", "HEAD"])
            .current_dir(rl_plugin.origin_plugin_path());
        let commit_hash = run_logged_command(command, logger).await?.trim().to_owned();

        rl_plugin
            .metadata_mut()
            .new_install(Some(commit_hash), git_ref);
    }

    write_metadata(rl_plugin).await?;

    let line = format!("plugin installed: {}", entrypoint.display());
    logger.log(&line, LogLevel::INFO).await?;

    Ok(entrypoint)
}

async fn pre_install_checks(
    rl_plugin: &RecklessPlugin,
    plugin_name: &str,
    git_ref: Option<&String>,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    if rl_plugin.path().exists() {
        let line = format!("{plugin_name} is already installed");
        logger.log(&line, LogLevel::UNUSUAL).await?;
        return Err(RecklessError::new(RecklessErrorCode::AlreadyInstalled, line).into());
    }

    if let Some(installable) = rl_plugin.manifest().installable {
        if !installable {
            let line =
                format!("{plugin_name} is not reckless-installable according to their manifest");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            return Err(RecklessError::new(RecklessErrorCode::NotInstallable, line).into());
        }
    }

    if rl_plugin.is_local_path() && git_ref.is_some() {
        let line = "git refs are not supported for local paths";
        logger.log(line, LogLevel::UNUSUAL).await?;
        return Err(RecklessError::new(RecklessErrorCode::InvalidParams, line).into());
    }

    Ok(())
}

pub async fn handle_uninstall(
    plugin: Plugin<PluginState>,
    target: String,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Uninstall, verbose);

    let (plugin_name, git_ref) = match parse_target(&target) {
        Ok((pn, g)) => (pn, g),
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::InvalidParams, logger));
        }
    };
    logger.set_plugin_name(Some(plugin_name.clone()));
    if git_ref.is_some() {
        let line = "git refs are not supported here";
        logger.log(line, LogLevel::UNUSUAL).await?;
        return Err(rpc_error(RecklessErrorCode::InvalidParams, line, logger));
    }

    let uninstall_result = match uninstall(plugin.clone(), plugin_name.clone(), &mut logger).await {
        Ok(requires_restart) => UninstallResult {
            plugin_name,
            requires_restart,
        },
        Err(e) => {
            let line = format!("{plugin_name} NOT uninstalled: {e}");
            let kind =
                extract_reckless_error(&e).map_or(RecklessErrorCode::UninstallFailed, |re| re.kind);
            let level = if kind == RecklessErrorCode::NotInstalled {
                LogLevel::UNUSUAL
            } else {
                LogLevel::BROKEN
            };
            logger.log(&line, level).await?;
            return Err(rpc_error(kind, line, logger));
        }
    };

    let response = UninstallResponse::new(uninstall_result, logger);

    Ok(json!(response))
}

async fn uninstall(
    plugin: Plugin<PluginState>,
    plugin_name: String,
    logger: &mut RecklessLogger<'_>,
) -> Result<bool, anyhow::Error> {
    let plugin_dir = plugin.state().reckless_dir.join(&plugin_name);
    let dir_exists = fs::symlink_metadata(&plugin_dir).await.is_ok();

    let mut entry_path: Option<PathBuf> = None;
    let mut option_names: HashSet<String> = HashSet::new();

    if dir_exists {
        match read_metadata(&plugin_name, &plugin_dir).await {
            Ok(rl_plugin) => {
                option_names.extend(rl_plugin.known_options().iter().cloned());
                match rl_plugin.get_entrypath() {
                    Ok(ep) => entry_path = Some(ep),
                    Err(e) => {
                        let line = format!("could not determine entrypoint for {plugin_name}: {e}");
                        logger.log(&line, LogLevel::UNUSUAL).await?;
                    }
                }
            }
            Err(e) => {
                let line = format!("could not read metadata for {plugin_name}: {e}");
                logger.log(&line, LogLevel::UNUSUAL).await?;
            }
        }
    }

    let running_plugins = cln_list_plugin_entries(plugin.clone()).await?;
    let running_matches =
        matching_running_plugins(&running_plugins, &plugin_dir, entry_path.as_deref());

    let manifest_probe_path = entry_path
        .clone()
        .or_else(|| running_matches.first().map(|p| PathBuf::from(&p.name)));

    if let Some(probe_path) = manifest_probe_path {
        if fs::symlink_metadata(&probe_path).await.is_ok() {
            match get_plugin_manifest(&probe_path, logger).await {
                Ok(manifest) => {
                    option_names.extend(manifest.options.into_iter().map(|o| o.name));
                }
                Err(e) => {
                    let line = format!(
                        "could not read manifest for {plugin_name}: {e}, using saved options"
                    );
                    logger.log(&line, LogLevel::UNUSUAL).await?;
                }
            }
        }
    }

    let mut errors: Vec<String> = Vec::new();
    let mut requires_restart = false;

    for running in &running_matches {
        if running.dynamic {
            if let Err(e) = cln_stop_plugin(
                plugin.clone(),
                &plugin_name,
                Path::new(&running.name),
                logger,
            )
            .await
            {
                errors.push(e.to_string());
            }
        } else {
            requires_restart = true;
            let line = format!(
                "{plugin_name} is not dynamic and will be stopped the next time the node restarts"
            );
            logger.log(&line, LogLevel::INFO).await?;
        }
    }

    let config_cleaned =
        match purge_plugin_from_config(&plugin, &plugin_dir, entry_path.as_deref(), &option_names)
            .await
        {
            Ok(found) => found,
            Err(e) => {
                let line = format!("failed to remove {plugin_name} from config: {e}");
                logger.log(&line, LogLevel::BROKEN).await?;
                errors.push(line);
                false
            }
        };

    if !errors.is_empty() {
        return Err(RecklessError::new(
            RecklessErrorCode::UninstallFailed,
            format!(
                "failed to cleanly uninstall {plugin_name}: {}",
                errors.join("; ")
            ),
        )
        .into());
    }

    if !dir_exists && running_matches.is_empty() && !config_cleaned {
        return Err(RecklessError::new(
            RecklessErrorCode::NotInstalled,
            format!("{plugin_name} is not installed"),
        )
        .into());
    }

    if dir_exists {
        fs::remove_dir_all(&plugin_dir).await?;
    }

    let line = format!("{plugin_name} uninstalled");
    logger.log(&line, LogLevel::INFO).await?;

    Ok(requires_restart)
}
