use std::{collections::HashSet, path::Path};

use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;

use crate::{
    error::{RecklessError, RecklessErrorCode, rpc_error, to_rpc_error},
    structs::{
        CommonResult, DisableResponse, EnableArgs, EnableResponse, PluginState, RecklessLogCommand,
        RecklessLogger, RecklessPlugin,
    },
    util::{
        add_plugin_to_config, cln_list_plugin_entries, cln_list_plugins, cln_start_plugin,
        cln_stop_plugin, get_plugin_manifest, matching_running_plugins, parse_options,
        parse_target, read_metadata, remove_plugin_from_config, write_metadata,
    },
};

pub async fn handle_enable(
    plugin: Plugin<PluginState>,
    enable_args: EnableArgs,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Enable, verbose);

    let (plugin_name, git_ref) = match parse_target(&enable_args.target) {
        Ok((n, g)) => (n, g),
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

    let plugin_dir = plugin.state().reckless_dir.join(&plugin_name);

    let mut rl_plugin = match read_metadata(&plugin_name, &plugin_dir).await {
        Ok(p) => p,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::NotInstalled, logger));
        }
    };

    let common_result = match enable_plugin(
        plugin.clone(),
        &mut rl_plugin,
        enable_args.options,
        &mut logger,
    )
    .await
    {
        Ok(()) => CommonResult { plugin_name },
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::StartFailed, logger));
        }
    };

    let response = EnableResponse::new(common_result, logger);

    Ok(json!(response))
}

pub async fn enable_plugin(
    plugin: Plugin<PluginState>,
    rl_plugin: &mut RecklessPlugin,
    options: Vec<(String, Option<String>)>,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    let entry_file = rl_plugin.manifest().entry_filename_str()?;
    let entry_path = rl_plugin.get_entrypath()?;

    let plugin_manifest = get_plugin_manifest(&entry_path, logger).await?;
    logger
        .log(&format!("{plugin_manifest:#?}"), LogLevel::TRACE)
        .await?;

    let option_names: Vec<String> = plugin_manifest
        .options
        .iter()
        .map(|o| o.name.clone())
        .collect();
    if rl_plugin.known_options() != option_names.as_slice() {
        rl_plugin.set_known_options(option_names);
        write_metadata(rl_plugin).await?;
    }

    let parsed_options = parse_options(&plugin_manifest, &options)?;

    if let Some(req_opts) = rl_plugin.manifest().required_options.as_ref() {
        for option in req_opts {
            if !parsed_options.iter().any(|(o, _)| o == option) {
                return Err(RecklessError::new(
                    RecklessErrorCode::MissingOption,
                    format!("option `{option}` is required"),
                )
                .with_detail("option", option.clone())
                .into());
            }
        }
    }

    let running_plugins = cln_list_plugins(plugin.clone(), logger).await?;
    if running_plugins.contains(&entry_file) {
        let line = format!("Plugin {} is already running", rl_plugin.name());
        logger.log(&line, LogLevel::INFO).await?;
        return Err(RecklessError::new(RecklessErrorCode::AlreadyRunning, line).into());
    }

    if plugin_manifest.is_dynamic() {
        cln_start_plugin(
            plugin.clone(),
            rl_plugin.name(),
            &entry_path,
            options,
            logger,
        )
        .await?;
    } else {
        let line = format!(
            "{} is not dynamic and will be started the next time the node starts",
            rl_plugin.name()
        );
        logger.log(&line, LogLevel::INFO).await?;
    }

    match add_plugin_to_config(plugin.clone(), entry_path, parsed_options, plugin_manifest).await {
        Ok(()) => {
            let line = format!("{} enabled", rl_plugin.name());
            logger.log(&line, LogLevel::INFO).await?;
        }
        Err(e) => {
            return Err(RecklessError::new(
                RecklessErrorCode::StartFailed,
                format!("{} failed to enable: {e}", rl_plugin.name()),
            )
            .into());
        }
    }

    Ok(())
}

pub async fn handle_disable(
    plugin: Plugin<PluginState>,
    target: String,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Disable, verbose);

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

    let plugin_dir = plugin.state().reckless_dir.join(&plugin_name);

    let rl_plugin = match read_metadata(&plugin_name, &plugin_dir).await {
        Ok(p) => p,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::NotInstalled, logger));
        }
    };

    let common_result = match disable_plugin(plugin.clone(), &rl_plugin, &mut logger).await {
        Ok(_) => CommonResult { plugin_name },
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let response = DisableResponse::new(common_result, logger);

    Ok(json!(response))
}

pub async fn disable_plugin(
    plugin: Plugin<PluginState>,
    rl_plugin: &RecklessPlugin,
    logger: &mut RecklessLogger<'_>,
) -> Result<Vec<(String, Option<String>)>, anyhow::Error> {
    let entry_path = rl_plugin.get_entrypath()?;

    let mut option_names: HashSet<String> = rl_plugin.known_options().iter().cloned().collect();

    match get_plugin_manifest(&entry_path, logger).await {
        Ok(manifest) => {
            logger
                .log(&format!("{manifest:#?}"), LogLevel::TRACE)
                .await?;
            option_names.extend(manifest.options.into_iter().map(|o| o.name));
        }
        Err(e) => {
            let line = format!(
                "could not read manifest for {}: {e}, using saved options",
                rl_plugin.name()
            );
            logger.log(&line, LogLevel::UNUSUAL).await?;
        }
    }

    let running_plugins = cln_list_plugin_entries(plugin.clone()).await?;
    let matches = matching_running_plugins(&running_plugins, rl_plugin.path(), Some(&entry_path));
    if matches.is_empty() {
        let line = format!("{} already stopped", rl_plugin.name());
        logger.log(&line, LogLevel::INFO).await?;
    } else {
        for running in matches {
            if running.dynamic {
                cln_stop_plugin(
                    plugin.clone(),
                    rl_plugin.name(),
                    Path::new(&running.name),
                    logger,
                )
                .await?;
            } else {
                let line = format!(
                    "{} is not dynamic and will be stopped the next time the node restarts",
                    rl_plugin.name()
                );
                logger.log(&line, LogLevel::INFO).await?;
            }
        }
    }

    let old_options = remove_plugin_from_config(plugin.clone(), entry_path, option_names).await?;
    let line = format!("{} disabled", rl_plugin.name());
    logger.log(&line, LogLevel::INFO).await?;

    Ok(old_options)
}
