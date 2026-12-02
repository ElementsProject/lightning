use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use anyhow::anyhow;
use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;
use tokio::{fs, process::Command};

use crate::{
    cmds::enable::enable_plugin,
    installers::{
        install_custom_plugin, install_go_plugin, install_nodejs_plugin, install_poetry_plugin,
        install_python_plugin, install_rust_plugin, install_uv_legacy_plugin, install_uv_plugin,
        install_uv_shebang_plugin,
    },
    structs::{
        CommonResult, InstallArgs, InstallResponse, InstallResult, Installer, PluginState,
        RecklessLogger, RecklessPlugin, RecklessTopic, UninstallResponse,
    },
    util::{
        cln_list_plugin_entries, cln_stop_plugin, copy_dir_all, get_plugin_manifest,
        matching_running_plugins, parse_install_target, parse_target, purge_plugin_from_config,
        read_metadata, run_logged_command, search_sources, write_metadata,
    },
};

pub async fn handle_install(
    plugin: Plugin<PluginState>,
    install_args: InstallArgs,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessTopic::Install, verbose);

    let mut search_results: HashMap<String, RecklessPlugin> = HashMap::new();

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
            return Err(e);
        }
    };

    if search_results.is_empty() {
        search_results = match search_sources(&plugin, Some(plugin_name.clone()), &mut logger).await
        {
            Ok(o) => o,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                return Err(e);
            }
        };
    }
    let Some(rl_plugin) = search_results.get_mut(&plugin_name) else {
        let line = format!("{plugin_name} not found in any known sources");
        logger.log(&line, LogLevel::UNUSUAL).await?;
        return Err(anyhow!(line));
    };

    pre_install_checks(rl_plugin, &plugin_name, git_ref.as_ref(), &mut logger).await?;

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
            if let Err(e) = uninstall(plugin.clone(), plugin_name.clone(), &mut logger).await {
                let line = format!("{plugin_name} uninstall failed: {e}");
                logger.log(&line, LogLevel::BROKEN).await?;
                return Err(e);
            }
            return Err(e);
        }
    }

    let mut install_result = InstallResult {
        plugin_name: plugin_name.clone(),
        enabled: false,
        installed_commit: rl_plugin
            .metadata()
            .installed_commit()
            .map(std::borrow::ToOwned::to_owned),
    };

    match enable_plugin(plugin.clone(), rl_plugin, install_args.options, &mut logger).await {
        Ok(()) => install_result.enabled = true,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            let line =
                format!("{plugin_name} failed to start, it may require options, read the logs!");
            logger.log(&line, LogLevel::UNUSUAL).await?;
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
        return Err(anyhow!(
            "origin path does not exist: {}",
            rl_plugin.origin_repo_path().display()
        ));
    }

    fs::create_dir_all(rl_plugin.path()).await?;

    if !rl_plugin.is_local_path() {
        let mut command = Command::new("git");
        command
            .args(["pull", "--ff-only"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "sync", "--recursive"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["submodule", "update", "--init", "--recursive"])
            .current_dir(rl_plugin.origin_repo_path());
        run_logged_command(command, logger).await?;

        let mut command = Command::new("git");
        command
            .args(["checkout", git_ref.as_deref().unwrap_or("HEAD")])
            .current_dir(rl_plugin.origin_plugin_path());
        run_logged_command(command, logger).await?;
    }

    fs::create_dir_all(rl_plugin.source_path()).await?;
    copy_dir_all(
        rl_plugin.origin_plugin_path(),
        rl_plugin.source_path(),
        logger,
    )
    .await?;

    let entrypoint = match rl_plugin.installer() {
        Installer::PythonUv => install_uv_plugin(rl_plugin, logger).await?,
        Installer::PythonUvShebang => install_uv_shebang_plugin(rl_plugin, logger).await?,
        Installer::PythonUvLegacy => install_uv_legacy_plugin(rl_plugin, logger).await?,
        Installer::PoetryVenv => install_poetry_plugin(rl_plugin, logger).await?,
        Installer::PyprojectViaPip | Installer::Python => {
            install_python_plugin(rl_plugin, logger).await?
        }
        Installer::Nodejs => install_nodejs_plugin(rl_plugin, logger).await?,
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
        let commit_hash = run_logged_command(command, logger).await?;

        let installed_ref = if let Some(gr) = &git_ref {
            gr.clone()
        } else {
            commit_hash
        };

        rl_plugin
            .metadata_mut()
            .new_install(Some(installed_ref), git_ref);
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
        return Err(anyhow!(line));
    }

    if let Some(installable) = rl_plugin.manifest().installable {
        if !installable {
            let line =
                format!("{plugin_name} is not reckless-installable according to their manifest");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            return Err(anyhow!(line));
        }
    }

    if rl_plugin.is_local_path() && git_ref.is_some() {
        let line = "git refs are not supported for local paths";
        logger.log(line, LogLevel::UNUSUAL).await?;
        return Err(anyhow!(line));
    }

    Ok(())
}

pub async fn handle_uninstall(
    plugin: Plugin<PluginState>,
    target: String,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessTopic::Uninstall, verbose);

    let (plugin_name, git_ref) = match parse_target(&target) {
        Ok((pn, g)) => (pn, g),
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(e);
        }
    };
    if git_ref.is_some() {
        let line = "git refs are not supported here";
        logger.log(line, LogLevel::UNUSUAL).await?;
        return Err(anyhow!(line));
    }

    let common_result = match uninstall(plugin.clone(), plugin_name.clone(), &mut logger).await {
        Ok(()) => CommonResult { plugin_name },
        Err(e) => {
            let line = format!("{plugin_name} NOT uninstalled: {e}");
            logger.log(&line, LogLevel::BROKEN).await?;
            return Err(anyhow!(line));
        }
    };

    let response = UninstallResponse::new(common_result, logger);

    Ok(json!(response))
}

async fn uninstall(
    plugin: Plugin<PluginState>,
    plugin_name: String,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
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
        return Err(anyhow!(
            "failed to cleanly uninstall {plugin_name}: {}",
            errors.join("; ")
        ));
    }

    if !dir_exists && running_matches.is_empty() && !config_cleaned {
        return Err(anyhow!("{plugin_name} is not installed"));
    }

    if dir_exists {
        fs::remove_dir_all(&plugin_dir).await?;
    }

    let line = format!("{plugin_name} uninstalled");
    logger.log(&line, LogLevel::INFO).await?;

    Ok(())
}
