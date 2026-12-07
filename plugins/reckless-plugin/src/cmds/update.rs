use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::anyhow;
use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;
use tokio::{fs, process::Command};

use crate::{
    cmds::{
        enable::{
            disable_plugin, enable_plugin, resolve_effective_options,
            update_disabled_plugin_options,
        },
        list::list_installed,
    },
    error::{RecklessError, RecklessErrorCode, rpc_error, to_rpc_error},
    installers::{
        install_custom_plugin, install_go_plugin, install_nodejs_plugin, install_poetry_plugin,
        install_python_plugin, install_rust_plugin, install_uv_legacy_plugin, install_uv_plugin,
        install_uv_shebang_plugin,
    },
    structs::{
        GetManifestResponse, Installer, PluginState, RecklessLogCommand, RecklessLogger,
        RecklessPlugin, UpdateArgs, UpdateResponse, UpdateResult, UpdateStatus,
    },
    util::{
        cln_list_plugin_entries, cln_list_plugins, cln_stop_plugin, copy_dir_all,
        get_plugin_manifest, is_plugin_enabled_in_config, matching_running_plugins, parse_target,
        read_metadata, read_plugin_active_options, run_logged_command, search_sources_detailed,
        write_metadata,
    },
};

static UPDATE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_update_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let seq = UPDATE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{millis}-{seq}")
}

enum StageOutcome {
    AlreadyUpToDate { commit_hash: String },
    UpdateAvailable { commit_hash: String },
    Skipped { reason: String },
    Staged(StagedUpdate),
}

struct StagedUpdate {
    staged_source_parent: PathBuf,
    staged_entry_dir: PathBuf,
    staged_entry_path: PathBuf,
    staged_manifest: GetManifestResponse,
    installed_commit: Option<String>,
    requested_commit: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn handle_update(
    plugin: Plugin<PluginState>,
    install_args: UpdateArgs,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Update, verbose);
    let explicit_target = install_args.target.is_some();
    if let Some(ref raw_target) = install_args.target {
        if let Ok((plugin_name, _)) = parse_target(raw_target) {
            logger.set_plugin_name(Some(plugin_name));
        }
    }

    let wants_option_change = !install_args.options.is_empty() || install_args.reset_options;
    if wants_option_change {
        if !explicit_target {
            let line = "options and --reset-options require a specific target plugin";
            logger.log(line, LogLevel::UNUSUAL).await?;
            return Err(rpc_error(RecklessErrorCode::InvalidParams, line, logger));
        }
        if install_args.check {
            let line = "options and --reset-options cannot be used with --check";
            logger.log(line, LogLevel::UNUSUAL).await?;
            return Err(rpc_error(RecklessErrorCode::InvalidParams, line, logger));
        }
    }

    let mut update_results = Vec::new();

    let mut ignore_pinned = false;

    let targets = match gather_update_targets(
        plugin.clone(),
        &install_args,
        &mut ignore_pinned,
        &mut logger,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return Err(to_rpc_error(e, RecklessErrorCode::UpdateFailed, logger)),
    };

    for target in targets {
        let (plugin_name, git_ref) = match parse_target(&target) {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                return Err(to_rpc_error(e, RecklessErrorCode::InvalidParams, logger));
            }
        };
        logger.set_plugin_name(Some(plugin_name.clone()));

        let plugin_dir = plugin.state().reckless_dir.join(&plugin_name);
        let mut old_rl_plugin = match read_metadata(&plugin_name, &plugin_dir).await {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                if explicit_target {
                    return Err(to_rpc_error(e, RecklessErrorCode::NotInstalled, logger));
                }
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::Failed,
                    enabled: false,
                    running: false,
                    requires_restart: false,
                    old_commit: None,
                    new_commit: None,
                    error: Some(e.to_string()),
                });
                continue;
            }
        };

        let old_commit = old_rl_plugin
            .metadata()
            .installed_commit()
            .map(ToOwned::to_owned);

        let (was_enabled, was_running) = match plugin_active_state(&plugin, &old_rl_plugin).await {
            Ok(state) => state,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                if explicit_target {
                    return Err(to_rpc_error(e, RecklessErrorCode::UpdateFailed, logger));
                }
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::Failed,
                    enabled: false,
                    running: false,
                    requires_restart: false,
                    old_commit,
                    new_commit: None,
                    error: Some(e.to_string()),
                });
                continue;
            }
        };

        if let Some(pinned_ref) = old_rl_plugin.metadata().requested_commit() {
            if !ignore_pinned {
                let reason = format!("version-pinned to {pinned_ref}");
                let line = format!("skipping {plugin_name}: {reason}");
                logger.log(&line, LogLevel::INFO).await?;
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::Skipped,
                    enabled: was_enabled,
                    running: was_running,
                    requires_restart: false,
                    old_commit,
                    new_commit: None,
                    error: Some(reason),
                });
                continue;
            }
        }

        let mut detailed =
            match search_sources_detailed(&plugin, Some(plugin_name.clone()), &mut logger).await {
                Ok(o) => o,
                Err(e) => {
                    logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                    if explicit_target {
                        return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
                    }
                    update_results.push(UpdateResult {
                        plugin_name,
                        status: UpdateStatus::Failed,
                        enabled: was_enabled,
                        running: was_running,
                        requires_restart: false,
                        old_commit,
                        new_commit: None,
                        error: Some(e.to_string()),
                    });
                    continue;
                }
            };
        let Some(new_rl_plugin) = detailed.plugins.get_mut(&plugin_name) else {
            let (err, code) = if let Some(tool_err) = detailed.missing_tools.remove(&plugin_name) {
                logger.log(&tool_err.to_string(), LogLevel::UNUSUAL).await?;
                (tool_err, RecklessErrorCode::MissingBuildTool)
            } else {
                let line = format!("{plugin_name} not found in any known sources");
                logger.log(&line, LogLevel::UNUSUAL).await?;
                (
                    RecklessError::new(RecklessErrorCode::PluginNotFound, line),
                    RecklessErrorCode::PluginNotFound,
                )
            };
            if explicit_target {
                return Err(to_rpc_error(err.into(), code, logger));
            }
            update_results.push(UpdateResult {
                plugin_name,
                status: UpdateStatus::Failed,
                enabled: was_enabled,
                running: was_running,
                requires_restart: false,
                old_commit,
                new_commit: None,
                error: Some(err.to_string()),
            });
            continue;
        };

        if let Err(e) = check_upgradeable(&old_rl_plugin, new_rl_plugin, ignore_pinned) {
            let line = format!("{plugin_name} is not upgradeable: {e}");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            if explicit_target {
                return Err(to_rpc_error(e, RecklessErrorCode::UpdateFailed, logger));
            }
            update_results.push(UpdateResult {
                plugin_name,
                status: UpdateStatus::Failed,
                enabled: was_enabled,
                running: was_running,
                requires_restart: false,
                old_commit,
                new_commit: None,
                error: Some(e.to_string()),
            });
            continue;
        }

        let stage_result = prepare_staged_update(
            git_ref.clone(),
            &old_rl_plugin,
            new_rl_plugin,
            &mut logger,
            install_args.developer,
            install_args.check,
        )
        .await;

        match stage_result {
            Ok(StageOutcome::AlreadyUpToDate { commit_hash }) => {
                if !install_args.check
                    && old_rl_plugin.metadata().requested_commit() != git_ref.as_deref()
                {
                    old_rl_plugin.metadata_mut().set_requested_commit(git_ref);
                    if let Err(e) = write_metadata(&old_rl_plugin).await {
                        logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                        if explicit_target {
                            return Err(to_rpc_error(e, RecklessErrorCode::UpdateFailed, logger));
                        }
                        update_results.push(UpdateResult {
                            plugin_name,
                            status: UpdateStatus::Failed,
                            enabled: was_enabled,
                            running: was_running,
                            requires_restart: false,
                            old_commit,
                            new_commit: Some(commit_hash),
                            error: Some(e.to_string()),
                        });
                        continue;
                    }
                }
                let mut status = UpdateStatus::Unchanged;
                let mut running = was_running;
                let mut requires_restart = false;
                if !install_args.check && wants_option_change {
                    if was_enabled {
                        match enable_plugin(
                            plugin.clone(),
                            &mut old_rl_plugin,
                            install_args.options.clone(),
                            install_args.reset_options,
                            &mut logger,
                        )
                        .await
                        {
                            Ok(outcome) => {
                                if outcome.changed {
                                    status = UpdateStatus::Updated;
                                }
                                running = outcome.running;
                                requires_restart = outcome.requires_restart;
                            }
                            Err(e) => {
                                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                                return Err(to_rpc_error(
                                    e,
                                    RecklessErrorCode::StartFailed,
                                    logger,
                                ));
                            }
                        }
                    } else {
                        match update_disabled_plugin_options(
                            &mut old_rl_plugin,
                            install_args.options.clone(),
                            install_args.reset_options,
                            &mut logger,
                        )
                        .await
                        {
                            Ok(true) => status = UpdateStatus::Updated,
                            Ok(false) => {}
                            Err(e) => {
                                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                                return Err(to_rpc_error(
                                    e,
                                    RecklessErrorCode::StartFailed,
                                    logger,
                                ));
                            }
                        }
                    }
                }
                update_results.push(UpdateResult {
                    plugin_name,
                    status,
                    enabled: was_enabled,
                    running,
                    requires_restart,
                    old_commit,
                    new_commit: Some(commit_hash),
                    error: None,
                });
            }
            Ok(StageOutcome::UpdateAvailable { commit_hash }) => {
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::UpdateAvailable,
                    enabled: was_enabled,
                    running: was_running,
                    requires_restart: false,
                    old_commit,
                    new_commit: Some(commit_hash),
                    error: None,
                });
            }
            Ok(StageOutcome::Skipped { reason }) => {
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::Skipped,
                    enabled: was_enabled,
                    running: was_running,
                    requires_restart: false,
                    old_commit,
                    new_commit: None,
                    error: Some(reason),
                });
            }
            Ok(StageOutcome::Staged(staged)) => {
                let new_commit = staged.installed_commit.clone();
                match activate_staged_update(
                    plugin.clone(),
                    &mut old_rl_plugin,
                    new_rl_plugin,
                    staged,
                    was_enabled,
                    was_running,
                    &install_args.options,
                    install_args.reset_options,
                    &mut logger,
                )
                .await
                {
                    Ok(outcome) => {
                        update_results.push(UpdateResult {
                            plugin_name,
                            status: UpdateStatus::Updated,
                            enabled: outcome.enabled,
                            running: outcome.running,
                            requires_restart: outcome.requires_restart,
                            old_commit,
                            new_commit,
                            error: None,
                        });
                    }
                    Err(e) => {
                        logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                        if explicit_target {
                            return Err(to_rpc_error(e, RecklessErrorCode::StartFailed, logger));
                        }
                        update_results.push(UpdateResult {
                            plugin_name,
                            status: UpdateStatus::Failed,
                            enabled: was_enabled,
                            running: was_running,
                            requires_restart: false,
                            old_commit,
                            new_commit,
                            error: Some(e.to_string()),
                        });
                    }
                }
            }
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                if let Some(deps) = &new_rl_plugin.manifest().dependencies {
                    let line = format!(
                        "Make sure you have the following system dependencies installed: {}",
                        deps.join(", ")
                    );
                    logger.log(&line, LogLevel::UNUSUAL).await?;
                }
                if explicit_target {
                    return Err(to_rpc_error(e, RecklessErrorCode::BuildFailed, logger));
                }
                update_results.push(UpdateResult {
                    plugin_name,
                    status: UpdateStatus::Failed,
                    enabled: was_enabled,
                    running: was_running,
                    requires_restart: false,
                    old_commit,
                    new_commit: None,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    if !explicit_target {
        logger.set_plugin_name(None);
    }

    let response = UpdateResponse::new(update_results, logger);

    Ok(json!(response))
}

async fn plugin_active_state(
    plugin: &Plugin<PluginState>,
    rl_plugin: &RecklessPlugin,
) -> Result<(bool, bool), anyhow::Error> {
    let entry_path = rl_plugin.get_entrypath()?;
    let running_entries = cln_list_plugin_entries(plugin.clone()).await?;
    let is_running =
        matching_running_plugins(&running_entries, rl_plugin.path(), Some(&entry_path))
            .iter()
            .any(|p| p.active);
    let is_enabled = is_plugin_enabled_in_config(plugin, &entry_path).await?;
    Ok((is_enabled, is_running))
}

fn check_upgradeable(
    old_rl_plugin: &RecklessPlugin,
    new_rl_plugin: &RecklessPlugin,
    ignore_pinned: bool,
) -> Result<(), anyhow::Error> {
    if old_rl_plugin.metadata().requested_commit().is_some() && !ignore_pinned {
        return Err(anyhow!("version-pinned plugin: {}", old_rl_plugin.name()));
    }

    if !new_rl_plugin.origin_plugin_path().exists() {
        return Err(RecklessError::new(
            RecklessErrorCode::SourceError,
            format!(
                "repo does not exist: {}",
                new_rl_plugin.origin_repo_path().display()
            ),
        )
        .into());
    }

    if let Some(installable) = new_rl_plugin.manifest().installable {
        if !installable {
            return Err(RecklessError::new(
                RecklessErrorCode::NotInstallable,
                format!(
                    "{} is not reckless-installable according to their manifest",
                    new_rl_plugin.name()
                ),
            )
            .into());
        }
    }
    Ok(())
}

async fn gather_update_targets(
    plugin: Plugin<PluginState>,
    install_args: &UpdateArgs,
    ignore_pinned: &mut bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<String>, anyhow::Error> {
    if let Some(target) = &install_args.target {
        *ignore_pinned = true;
        Ok(vec![target.clone()])
    } else {
        let listinstalled = match list_installed(plugin).await {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                return Err(e);
            }
        };
        let mut targets: Vec<String> = listinstalled.into_keys().collect();
        targets.sort_unstable();
        Ok(targets)
    }
}

async fn resolve_remote_branch(origin_plugin_path: &Path, git_ref: &str) -> bool {
    Command::new("git")
        .args([
            "show-ref",
            "--verify",
            "--quiet",
            &format!("refs/remotes/origin/{git_ref}"),
        ])
        .current_dir(origin_plugin_path)
        .status()
        .await
        .is_ok_and(|s| s.success())
}

async fn prepare_staged_update(
    git_ref: Option<String>,
    old_rl_plugin: &RecklessPlugin,
    new_rl_plugin: &mut RecklessPlugin,
    logger: &mut RecklessLogger<'_>,
    developer: bool,
    check_only: bool,
) -> Result<StageOutcome, anyhow::Error> {
    let (installed_commit, requested_commit) = if new_rl_plugin.is_local_path() {
        if check_only {
            let reason = "local path plugin cannot be checked without rebuilding".to_owned();
            logger
                .log(
                    &format!("skipping {}: {reason}", old_rl_plugin.name()),
                    LogLevel::INFO,
                )
                .await?;
            return Ok(StageOutcome::Skipped { reason });
        }
        (None, None)
    } else {
        let map_source_err = |e: anyhow::Error| -> anyhow::Error {
            RecklessError::new(RecklessErrorCode::SourceError, e.to_string()).into()
        };
        let mut command = Command::new("git");
        command
            .args(["pull", "--ff-only"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "sync", "--recursive"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "update", "--init", "--recursive"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger)
            .await
            .map_err(map_source_err)?;

        let commit_hash = if check_only {
            let rev_spec = match git_ref.as_deref() {
                None => "HEAD".to_owned(),
                Some(gr) => {
                    if resolve_remote_branch(new_rl_plugin.origin_plugin_path(), gr).await {
                        format!("refs/remotes/origin/{gr}^{{commit}}")
                    } else {
                        format!("{gr}^{{commit}}")
                    }
                }
            };
            let mut command = Command::new("git");
            command
                .args(["rev-parse", "--verify", &rev_spec])
                .current_dir(new_rl_plugin.origin_plugin_path());
            run_logged_command(command, logger)
                .await
                .map_err(map_source_err)?
                .trim()
                .to_owned()
        } else {
            let checkout_target = match git_ref.as_deref() {
                None => "HEAD".to_owned(),
                Some(gr) => {
                    if resolve_remote_branch(new_rl_plugin.origin_plugin_path(), gr).await {
                        format!("refs/remotes/origin/{gr}")
                    } else {
                        gr.to_owned()
                    }
                }
            };
            let mut command = Command::new("git");
            command
                .args(["checkout", &checkout_target])
                .current_dir(new_rl_plugin.origin_plugin_path());
            run_logged_command(command, logger)
                .await
                .map_err(map_source_err)?;

            let mut command = Command::new("git");
            command
                .args(["rev-parse", "HEAD"])
                .current_dir(new_rl_plugin.origin_plugin_path());
            run_logged_command(command, logger)
                .await
                .map_err(map_source_err)?
                .trim()
                .to_owned()
        };

        if let Some(installed_commit) = old_rl_plugin.metadata().installed_commit() {
            if installed_commit == commit_hash {
                let line = format!(
                    "{} is already on the latest version: {commit_hash}",
                    old_rl_plugin.name()
                );
                logger.log(&line, LogLevel::INFO).await?;
                return Ok(StageOutcome::AlreadyUpToDate { commit_hash });
            }
        } else {
            let line = format!(
                "{} should have a git commit hash for the current install",
                old_rl_plugin.name()
            );
            logger.log(&line, LogLevel::UNUSUAL).await?;
        }

        if check_only {
            let old_desc = old_rl_plugin
                .metadata()
                .installed_commit()
                .unwrap_or("unknown");
            let line = format!(
                "{} has an update available: {old_desc} -> {commit_hash}",
                old_rl_plugin.name()
            );
            logger.log(&line, LogLevel::INFO).await?;
            return Ok(StageOutcome::UpdateAvailable { commit_hash });
        }

        let line = format!(
            "updating {} from {} to {commit_hash}",
            old_rl_plugin.name(),
            old_rl_plugin
                .metadata()
                .installed_commit()
                .unwrap_or("unknown")
        );
        logger.log(&line, LogLevel::INFO).await?;

        (Some(commit_hash), git_ref)
    };

    let update_id = next_update_id();
    let plugin_dir = new_rl_plugin.path().clone();
    let staged_source_parent = plugin_dir.join(format!("source-{update_id}"));
    let staged_source_path = staged_source_parent.join(new_rl_plugin.name());
    let staged_entry_dir = plugin_dir.join(format!(".staging-{update_id}"));

    let build_res = build_staged_update(
        new_rl_plugin,
        &staged_source_path,
        &staged_entry_dir,
        logger,
        developer,
    )
    .await;

    new_rl_plugin.set_staged_entry_dir(None);

    match build_res {
        Ok((staged_entry_path, staged_manifest)) => Ok(StageOutcome::Staged(StagedUpdate {
            staged_source_parent,
            staged_entry_dir,
            staged_entry_path,
            staged_manifest,
            installed_commit,
            requested_commit,
        })),
        Err(e) => {
            remove_dir_if_exists(&staged_entry_dir, logger).await;
            remove_dir_if_exists(&staged_source_parent, logger).await;
            Err(e)
        }
    }
}

async fn build_staged_update(
    new_rl_plugin: &mut RecklessPlugin,
    staged_source_path: &Path,
    staged_entry_dir: &Path,
    logger: &mut RecklessLogger<'_>,
    developer: bool,
) -> Result<(PathBuf, GetManifestResponse), anyhow::Error> {
    fs::create_dir_all(staged_source_path).await?;
    fs::create_dir_all(staged_entry_dir).await?;

    copy_dir_all(
        new_rl_plugin.origin_plugin_path(),
        staged_source_path,
        logger,
    )
    .await?;

    new_rl_plugin.set_source_path(staged_source_path.to_path_buf());
    new_rl_plugin.set_staged_entry_dir(Some(staged_entry_dir.to_path_buf()));

    let staged_entry_path = match new_rl_plugin.installer() {
        Installer::PythonUv => install_uv_plugin(new_rl_plugin, logger, developer).await?,
        Installer::PythonUvShebang => install_uv_shebang_plugin(new_rl_plugin, logger).await?,
        Installer::PythonUvLegacy => install_uv_legacy_plugin(new_rl_plugin, logger).await?,
        Installer::PoetryVenv => install_poetry_plugin(new_rl_plugin, logger, developer).await?,
        Installer::PyprojectViaPip | Installer::Python => {
            install_python_plugin(new_rl_plugin, logger).await?
        }
        Installer::Nodejs => install_nodejs_plugin(new_rl_plugin, logger, developer).await?,
        Installer::Rust => install_rust_plugin(new_rl_plugin, logger, developer).await?,
        Installer::Go => install_go_plugin(new_rl_plugin, logger).await?,
        Installer::Custom => install_custom_plugin(new_rl_plugin, logger).await?,
    };

    // Validate the newly built plugin responds to getmanifest before stopping
    // or touching the currently installed version.
    let staged_manifest = get_plugin_manifest(&staged_entry_path, logger).await?;

    Ok((staged_entry_path, staged_manifest))
}

struct ActivateOutcome {
    enabled: bool,
    running: bool,
    requires_restart: bool,
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn activate_staged_update(
    plugin: Plugin<PluginState>,
    old_rl_plugin: &mut RecklessPlugin,
    new_rl_plugin: &mut RecklessPlugin,
    staged: StagedUpdate,
    was_enabled: bool,
    was_running: bool,
    option_overrides: &[(String, Option<String>)],
    reset_options: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<ActivateOutcome, anyhow::Error> {
    let plugin_dir = old_rl_plugin.path().clone();
    let old_entry_path = old_rl_plugin.get_entrypath()?;
    let old_entry_filename = old_rl_plugin.manifest().entry_filename()?.to_owned();
    let new_entry_path = new_rl_plugin.get_entrypath()?;
    let new_entry_file = new_rl_plugin.manifest().entry_filename_str()?;

    let new_known_options: Vec<String> = staged
        .staged_manifest
        .options
        .iter()
        .map(|o| o.name.clone())
        .collect();
    new_rl_plugin.set_known_options(new_known_options.clone());

    let precheck_base = if was_enabled {
        let lookup_names = if old_rl_plugin.known_options().is_empty() {
            new_known_options.as_slice()
        } else {
            old_rl_plugin.known_options()
        };
        read_plugin_active_options(&plugin, lookup_names).await?
    } else {
        old_rl_plugin.saved_options().to_vec()
    };

    let disabled_saved_options = match resolve_effective_options(
        &staged.staged_manifest,
        new_rl_plugin,
        &precheck_base,
        option_overrides,
        reset_options,
        was_enabled,
        logger,
    )
    .await
    {
        Ok((_, canonical)) => canonical,
        Err(e) => {
            remove_dir_if_exists(&staged.staged_entry_dir, logger).await;
            remove_dir_if_exists(&staged.staged_source_parent, logger).await;
            return Err(e);
        }
    };

    let (old_options, disable_requires_restart) = if was_enabled {
        match disable_plugin(plugin.clone(), old_rl_plugin, logger).await {
            Ok(outcome) => (outcome.old_options, outcome.requires_restart),
            Err(e) => {
                remove_dir_if_exists(&staged.staged_entry_dir, logger).await;
                remove_dir_if_exists(&staged.staged_source_parent, logger).await;
                return Err(anyhow!(
                    "Disabling {} before update failed. It might be in an inconsistent state: {e}",
                    old_rl_plugin.name()
                ));
            }
        }
    } else {
        (Vec::new(), false)
    };

    let backup_dir = plugin_dir.join(format!(".backup-{}", next_update_id()));
    let backup_entry_path = backup_dir.join(&old_entry_filename);

    let mut backed_up = false;
    let mut new_entry_installed = false;
    let mut metadata_written = false;

    let activate_res: Result<ActivateOutcome, anyhow::Error> = async {
        fs::create_dir_all(&backup_dir).await?;
        if fs::symlink_metadata(&old_entry_path).await.is_ok() {
            fs::rename(&old_entry_path, &backup_entry_path).await?;
            backed_up = true;
        }

        fs::rename(&staged.staged_entry_path, &new_entry_path).await?;
        new_entry_installed = true;

        new_rl_plugin
            .metadata_mut()
            .new_install(staged.installed_commit, staged.requested_commit);
        if was_enabled {
            new_rl_plugin.set_saved_options(old_options.clone());
        } else {
            new_rl_plugin.set_saved_options(disabled_saved_options);
        }
        write_metadata(new_rl_plugin).await?;
        metadata_written = true;

        if was_enabled {
            let enable_outcome = enable_plugin(
                plugin.clone(),
                new_rl_plugin,
                option_overrides.to_vec(),
                reset_options,
                logger,
            )
            .await?;
            Ok(ActivateOutcome {
                enabled: true,
                running: enable_outcome.running,
                requires_restart: disable_requires_restart || enable_outcome.requires_restart,
            })
        } else {
            Ok(ActivateOutcome {
                enabled: false,
                running: was_running,
                requires_restart: false,
            })
        }
    }
    .await;

    match activate_res {
        Ok(outcome) => {
            remove_dir_if_exists(&staged.staged_entry_dir, logger).await;
            remove_dir_if_exists(&backup_dir, logger).await;
            cleanup_old_managed_source(
                &plugin_dir,
                old_rl_plugin.source_path(),
                &staged.staged_source_parent,
                logger,
            )
            .await;

            let line = format!("plugin updated: {}", new_entry_path.display());
            logger.log(&line, LogLevel::INFO).await?;

            Ok(outcome)
        }
        Err(err) => {
            let line = format!(
                "Activating updated {} failed: {err}, rolling back to previous version",
                new_rl_plugin.name()
            );
            logger.log(&line, LogLevel::UNUSUAL).await?;

            if was_enabled {
                if let Ok(running) = cln_list_plugins(plugin.clone(), logger).await {
                    if running.contains(&new_entry_file) {
                        let _ = cln_stop_plugin(
                            plugin.clone(),
                            new_rl_plugin.name(),
                            &new_entry_path,
                            logger,
                        )
                        .await;
                    }
                }
            }

            if new_entry_installed {
                remove_path_if_exists(&new_entry_path, logger).await;
            }

            if backed_up {
                if let Err(rb_err) = fs::rename(&backup_entry_path, &old_entry_path).await {
                    let line = format!(
                        "Failed to restore previous entrypoint for {}: {rb_err}",
                        old_rl_plugin.name()
                    );
                    let _ = logger.log(&line, LogLevel::BROKEN).await;
                }
            }

            if metadata_written {
                if let Err(rb_err) = write_metadata(old_rl_plugin).await {
                    let line = format!(
                        "Failed to restore previous metadata for {}: {rb_err}",
                        old_rl_plugin.name()
                    );
                    let _ = logger.log(&line, LogLevel::BROKEN).await;
                }
            }

            remove_dir_if_exists(&staged.staged_entry_dir, logger).await;
            remove_dir_if_exists(&staged.staged_source_parent, logger).await;
            remove_dir_if_exists(&backup_dir, logger).await;

            if was_enabled {
                match enable_plugin(plugin.clone(), old_rl_plugin, old_options, true, logger).await
                {
                    Ok(_) => {
                        let line =
                            format!("Rolled back {} to previous version", old_rl_plugin.name());
                        let _ = logger.log(&line, LogLevel::INFO).await;
                    }
                    Err(rb_err) => {
                        let line = format!(
                            "Rolling back {} to previous version failed: {rb_err}",
                            old_rl_plugin.name()
                        );
                        let _ = logger.log(&line, LogLevel::BROKEN).await;
                    }
                }
            }

            Err(err)
        }
    }
}

async fn cleanup_old_managed_source(
    plugin_dir: &Path,
    old_source_path: &Path,
    new_source_parent: &Path,
    logger: &mut RecklessLogger<'_>,
) {
    let Some(old_source_parent) = old_source_path.parent() else {
        return;
    };
    if old_source_parent == new_source_parent {
        return;
    }
    if old_source_parent.parent() != Some(plugin_dir) {
        return;
    }
    let Some(dir_name) = old_source_parent.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    if dir_name != "source" && !dir_name.starts_with("source-") {
        return;
    }

    remove_dir_if_exists(old_source_parent, logger).await;
}

async fn remove_dir_if_exists(path: &Path, logger: &mut RecklessLogger<'_>) {
    if fs::symlink_metadata(path).await.is_ok() {
        if let Err(e) = fs::remove_dir_all(path).await {
            let line = format!(
                "failed to remove temporary directory {}: {e}",
                path.display()
            );
            let _ = logger.log(&line, LogLevel::UNUSUAL).await;
        }
    }
}

async fn remove_path_if_exists(path: &Path, logger: &mut RecklessLogger<'_>) {
    if let Ok(meta) = fs::symlink_metadata(path).await {
        let res = if meta.is_dir() {
            fs::remove_dir_all(path).await
        } else {
            fs::remove_file(path).await
        };
        if let Err(e) = res {
            let line = format!("failed to remove {}: {e}", path.display());
            let _ = logger.log(&line, LogLevel::UNUSUAL).await;
        }
    }
}
