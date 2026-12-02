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
        enable::{disable_plugin, enable_plugin},
        list::list_installed,
    },
    installers::{
        install_custom_plugin, install_go_plugin, install_nodejs_plugin, install_poetry_plugin,
        install_python_plugin, install_rust_plugin, install_uv_legacy_plugin, install_uv_plugin,
        install_uv_shebang_plugin,
    },
    structs::{
        InstallResult, Installer, PluginState, RecklessLogger, RecklessPlugin, RecklessTopic,
        UpdateArgs, UpdateResponse,
    },
    util::{
        cln_list_plugins, cln_stop_plugin, copy_dir_all, get_plugin_manifest,
        is_plugin_enabled_in_config, parse_target, read_metadata, run_logged_command,
        search_sources, write_metadata,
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
    AlreadyUpToDate,
    Staged(StagedUpdate),
}

struct StagedUpdate {
    staged_source_parent: PathBuf,
    staged_entry_dir: PathBuf,
    staged_entry_path: PathBuf,
    installed_commit: Option<String>,
    requested_commit: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn handle_update(
    plugin: Plugin<PluginState>,
    install_args: UpdateArgs,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessTopic::Install, verbose);
    let mut update_results = Vec::new();

    let mut ignore_pinned = false;

    let targets = gather_update_targets(
        plugin.clone(),
        &install_args,
        &mut ignore_pinned,
        &mut logger,
    )
    .await?;

    for target in targets {
        let (plugin_name, git_ref) = match parse_target(&target) {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                return Err(e);
            }
        };
        let mut search_results =
            match search_sources(&plugin, Some(plugin_name.clone()), &mut logger).await {
                Ok(o) => o,
                Err(e) => {
                    logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                    continue;
                }
            };
        let Some(new_rl_plugin) = search_results.get_mut(&plugin_name) else {
            let line = format!("{plugin_name} not found in any known sources");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            continue;
        };

        let plugin_dir = plugin.state().reckless_dir.join(&plugin_name);

        let mut old_rl_plugin = match read_metadata(&plugin_name, &plugin_dir).await {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                continue;
            }
        };

        if let Err(e) = check_upgradeable(&old_rl_plugin, new_rl_plugin, ignore_pinned) {
            let line = format!("{plugin_name} is not upgradeable: {e}");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            continue;
        }

        let was_enabled = match is_plugin_active(&plugin, &old_rl_plugin, &mut logger).await {
            Ok(active) => active,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                continue;
            }
        };

        let stage_result = prepare_staged_update(
            git_ref.clone(),
            &old_rl_plugin,
            new_rl_plugin,
            &mut logger,
            install_args.developer,
        )
        .await;

        match stage_result {
            Ok(StageOutcome::AlreadyUpToDate) => {
                update_results.push(InstallResult {
                    plugin_name: plugin_name.clone(),
                    enabled: was_enabled,
                    installed_commit: old_rl_plugin
                        .metadata()
                        .installed_commit()
                        .map(std::borrow::ToOwned::to_owned),
                });
            }
            Ok(StageOutcome::Staged(staged)) => {
                match activate_staged_update(
                    plugin.clone(),
                    &mut old_rl_plugin,
                    new_rl_plugin,
                    staged,
                    was_enabled,
                    &mut logger,
                )
                .await
                {
                    Ok(enabled) => {
                        update_results.push(InstallResult {
                            plugin_name: plugin_name.clone(),
                            enabled,
                            installed_commit: new_rl_plugin
                                .metadata()
                                .installed_commit()
                                .map(std::borrow::ToOwned::to_owned),
                        });
                    }
                    Err(e) => {
                        logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                    }
                }
            }
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                if let Some(deps) = &new_rl_plugin.manifest().dependencies {
                    let line = format!(
                        "Make sure you have the following system dependencies installed: {}",
                        deps.join(", ")
                    );
                    logger.log(&line, LogLevel::UNUSUAL).await?;
                }
            }
        }
    }

    if update_results.is_empty() {
        let line = "No updates succeeded";
        logger.log(line, LogLevel::UNUSUAL).await?;
        return Err(anyhow!(line));
    }

    let response = UpdateResponse::new(update_results, logger);

    Ok(json!(response))
}

async fn is_plugin_active(
    plugin: &Plugin<PluginState>,
    rl_plugin: &RecklessPlugin,
    logger: &mut RecklessLogger<'_>,
) -> Result<bool, anyhow::Error> {
    let entry_file = rl_plugin.manifest().entry_filename_str()?;
    let entry_path = rl_plugin.get_entrypath()?;

    let running_plugins = cln_list_plugins(plugin.clone(), logger).await?;
    if running_plugins.contains(&entry_file) {
        return Ok(true);
    }

    is_plugin_enabled_in_config(plugin, &entry_path).await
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
        return Err(anyhow!(
            "repo does not exist: {}",
            new_rl_plugin.origin_repo_path().display()
        ));
    }

    if let Some(installable) = new_rl_plugin.manifest().installable {
        if !installable {
            return Err(anyhow!(
                "{} is not reckless-installable according to their manifest",
                new_rl_plugin.name()
            ));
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
        let mut targets = Vec::new();
        for (name, _) in listinstalled {
            targets.push(name);
        }
        Ok(targets)
    }
}

async fn prepare_staged_update(
    git_ref: Option<String>,
    old_rl_plugin: &RecklessPlugin,
    new_rl_plugin: &mut RecklessPlugin,
    logger: &mut RecklessLogger<'_>,
    developer: bool,
) -> Result<StageOutcome, anyhow::Error> {
    let (installed_commit, requested_commit) = if new_rl_plugin.is_local_path() {
        (None, None)
    } else {
        let mut command = Command::new("git");
        command
            .args(["pull", "--ff-only"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "sync", "--recursive"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "update", "--init", "--recursive"])
            .current_dir(new_rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["checkout", git_ref.as_deref().unwrap_or("HEAD")])
            .current_dir(new_rl_plugin.origin_plugin_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["rev-parse", "HEAD"])
            .current_dir(new_rl_plugin.origin_plugin_path());
        let commit_hash = run_logged_command(command, logger).await?;

        let ref_to_be_installed = if let Some(gr) = &git_ref {
            gr.clone()
        } else {
            commit_hash
        };

        if let Some(installed_commit) = old_rl_plugin.metadata().installed_commit() {
            if installed_commit == ref_to_be_installed {
                let line = format!(
                    "{} is already on the latest version: {ref_to_be_installed}",
                    old_rl_plugin.name()
                );
                logger.log(&line, LogLevel::INFO).await?;
                return Ok(StageOutcome::AlreadyUpToDate);
            }
        } else {
            let line = format!(
                "{} should have a git ref for the current install",
                old_rl_plugin.name()
            );
            logger.log(&line, LogLevel::UNUSUAL).await?;
        }

        let line = format!(
            "updating {} from {} to {ref_to_be_installed}",
            old_rl_plugin.name(),
            old_rl_plugin
                .metadata()
                .installed_commit()
                .ok_or_else(|| anyhow!("corrupted metadata: missing installed commit"))?
        );
        logger.log(&line, LogLevel::INFO).await?;

        (Some(ref_to_be_installed), git_ref)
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
        Ok(staged_entry_path) => Ok(StageOutcome::Staged(StagedUpdate {
            staged_source_parent,
            staged_entry_dir,
            staged_entry_path,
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
) -> Result<PathBuf, anyhow::Error> {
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
        Installer::PythonUv => install_uv_plugin(new_rl_plugin, logger).await?,
        Installer::PythonUvShebang => install_uv_shebang_plugin(new_rl_plugin, logger).await?,
        Installer::PythonUvLegacy => install_uv_legacy_plugin(new_rl_plugin, logger).await?,
        Installer::PoetryVenv => install_poetry_plugin(new_rl_plugin, logger).await?,
        Installer::PyprojectViaPip | Installer::Python => {
            install_python_plugin(new_rl_plugin, logger).await?
        }
        Installer::Nodejs => install_nodejs_plugin(new_rl_plugin, logger).await?,
        Installer::Rust => install_rust_plugin(new_rl_plugin, logger, developer).await?,
        Installer::Go => install_go_plugin(new_rl_plugin, logger).await?,
        Installer::Custom => install_custom_plugin(new_rl_plugin, logger).await?,
    };

    // Validate the newly built plugin responds to getmanifest before stopping
    // or touching the currently installed version.
    get_plugin_manifest(&staged_entry_path, logger).await?;

    Ok(staged_entry_path)
}

#[allow(clippy::too_many_lines)]
async fn activate_staged_update(
    plugin: Plugin<PluginState>,
    old_rl_plugin: &mut RecklessPlugin,
    new_rl_plugin: &mut RecklessPlugin,
    staged: StagedUpdate,
    was_enabled: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<bool, anyhow::Error> {
    let plugin_dir = old_rl_plugin.path().clone();
    let old_entry_path = old_rl_plugin.get_entrypath()?;
    let old_entry_filename = old_rl_plugin.manifest().entry_filename()?.to_owned();
    let new_entry_path = new_rl_plugin.get_entrypath()?;
    let new_entry_file = new_rl_plugin.manifest().entry_filename_str()?;

    let old_options = if was_enabled {
        match disable_plugin(plugin.clone(), old_rl_plugin, logger).await {
            Ok(o) => o,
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
        Vec::new()
    };

    let backup_dir = plugin_dir.join(format!(".backup-{}", next_update_id()));
    let backup_entry_path = backup_dir.join(&old_entry_filename);

    let mut backed_up = false;
    let mut new_entry_installed = false;
    let mut metadata_written = false;

    let activate_res: Result<(), anyhow::Error> = async {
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
        write_metadata(new_rl_plugin).await?;
        metadata_written = true;

        if was_enabled {
            enable_plugin(plugin.clone(), new_rl_plugin, old_options.clone(), logger).await?;
        }

        Ok(())
    }
    .await;

    match activate_res {
        Ok(()) => {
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

            Ok(was_enabled)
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
                match enable_plugin(plugin.clone(), old_rl_plugin, old_options, logger).await {
                    Ok(()) => {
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
