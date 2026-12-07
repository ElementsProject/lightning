use std::{collections::HashSet, path::Path};

use cln_plugin::{Plugin, options};
use cln_rpc::notifications::LogLevel;
use serde_json::json;

use crate::{
    error::{RecklessError, RecklessErrorCode, rpc_error, to_rpc_error},
    structs::{
        DisableResponse, DisableResult, EnableArgs, EnableResponse, EnableResult,
        GetManifestResponse, PluginState, RecklessLogCommand, RecklessLogger, RecklessPlugin,
    },
    util::{
        add_plugin_to_config, cln_list_plugin_entries, cln_start_plugin, cln_stop_plugin,
        format_parsed_options, get_plugin_manifest, is_plugin_enabled_in_config,
        matching_running_plugins, merge_options, options_match, parse_options, parse_target,
        read_metadata, read_plugin_active_options, remove_plugin_from_config, write_metadata,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnableOutcome {
    pub changed: bool,
    pub running: bool,
    pub requires_restart: bool,
}

#[derive(Debug, Clone)]
pub struct DisableOutcome {
    pub old_options: Vec<(String, Option<String>)>,
    pub running: bool,
    pub requires_restart: bool,
}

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

    let enable_result = match enable_plugin(
        plugin.clone(),
        &mut rl_plugin,
        enable_args.options,
        enable_args.reset_options,
        &mut logger,
    )
    .await
    {
        Ok(outcome) => EnableResult {
            plugin_name,
            running: outcome.running,
            requires_restart: outcome.requires_restart,
        },
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::StartFailed, logger));
        }
    };

    let response = EnableResponse::new(enable_result, logger);

    Ok(json!(response))
}

#[allow(clippy::type_complexity)]
pub async fn resolve_effective_options(
    plugin_manifest: &GetManifestResponse,
    rl_plugin: &RecklessPlugin,
    base_options: &[(String, Option<String>)],
    overrides: &[(String, Option<String>)],
    reset_options: bool,
    require_mandatory: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<
    (
        Vec<(String, Option<options::Value>)>,
        Vec<(String, Option<String>)>,
    ),
    anyhow::Error,
> {
    let base = if reset_options {
        Vec::new()
    } else {
        let manifest_names: HashSet<&str> = plugin_manifest
            .options
            .iter()
            .map(|o| o.name.as_str())
            .collect();
        let mut kept = Vec::new();
        for (name, value) in base_options {
            if manifest_names.contains(name.as_str()) {
                kept.push((name.clone(), value.clone()));
            } else {
                let line = format!(
                    "dropping stored option `{name}` no longer declared by {}",
                    rl_plugin.name()
                );
                logger.log(&line, LogLevel::UNUSUAL).await?;
            }
        }
        kept
    };

    let merged = merge_options(&base, overrides);
    let parsed_options = parse_options(plugin_manifest, &merged)?;

    if require_mandatory {
        if let Some(req_opts) = rl_plugin.manifest().required_options.as_ref() {
            let missing: Vec<String> = req_opts
                .iter()
                .filter(|option| !parsed_options.iter().any(|(o, _)| o == *option))
                .cloned()
                .collect();
            if let Some(first) = missing.first() {
                let msg = if missing.len() == 1 {
                    format!("option `{first}` is required")
                } else {
                    format!("required options are missing: {}", missing.join(", "))
                };
                return Err(RecklessError::new(RecklessErrorCode::MissingOption, msg)
                    .with_detail("option", first.clone())
                    .with_detail("options", missing)
                    .into());
            }
        }
    }

    let canonical_options = format_parsed_options(&parsed_options)?;
    Ok((parsed_options, canonical_options))
}

#[allow(clippy::too_many_lines)]
pub async fn enable_plugin(
    plugin: Plugin<PluginState>,
    rl_plugin: &mut RecklessPlugin,
    options: Vec<(String, Option<String>)>,
    reset_options: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<EnableOutcome, anyhow::Error> {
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

    let running_entries = cln_list_plugin_entries(plugin.clone()).await?;
    let running_matches =
        matching_running_plugins(&running_entries, rl_plugin.path(), Some(&entry_path));
    let is_running = !running_matches.is_empty();
    let is_enabled_in_config = is_plugin_enabled_in_config(&plugin, &entry_path).await?;

    let current_options = if is_enabled_in_config {
        read_plugin_active_options(&plugin, rl_plugin.known_options()).await?
    } else {
        rl_plugin.saved_options().to_vec()
    };

    let current_canonical = parse_options(&plugin_manifest, &current_options)
        .and_then(|p| format_parsed_options(&p))
        .unwrap_or_else(|_| current_options.clone());

    let (parsed_options, canonical_options) = resolve_effective_options(
        &plugin_manifest,
        rl_plugin,
        &current_options,
        &options,
        reset_options,
        true,
        logger,
    )
    .await?;

    let (running, requires_restart) = if is_running {
        if is_enabled_in_config && options_match(&current_canonical, &canonical_options) {
            if !options_match(rl_plugin.saved_options(), &canonical_options) {
                rl_plugin.set_saved_options(canonical_options);
                write_metadata(rl_plugin).await?;
            }
            let line = if options.is_empty() && !reset_options {
                format!("{} is already enabled and running", rl_plugin.name())
            } else {
                format!(
                    "{} is already running with the requested options",
                    rl_plugin.name()
                )
            };
            logger.log(&line, LogLevel::INFO).await?;
            return Ok(EnableOutcome {
                changed: false,
                running: true,
                requires_restart: false,
            });
        }

        if plugin_manifest.is_dynamic() && running_matches.iter().all(|p| p.dynamic) {
            for running in &running_matches {
                cln_stop_plugin(
                    plugin.clone(),
                    rl_plugin.name(),
                    Path::new(&running.name),
                    logger,
                )
                .await?;
            }
            if let Err(start_err) = cln_start_plugin(
                plugin.clone(),
                rl_plugin.name(),
                &entry_path,
                canonical_options.clone(),
                logger,
            )
            .await
            {
                let line = format!(
                    "Starting {} with new options failed: {start_err}, restoring previous options",
                    rl_plugin.name()
                );
                logger.log(&line, LogLevel::UNUSUAL).await?;
                if let Err(rb_err) = cln_start_plugin(
                    plugin.clone(),
                    rl_plugin.name(),
                    &entry_path,
                    current_canonical,
                    logger,
                )
                .await
                {
                    let line = format!(
                        "Restoring {} with previous options failed: {rb_err}",
                        rl_plugin.name()
                    );
                    let _ = logger.log(&line, LogLevel::BROKEN).await;
                }
                return Err(start_err);
            }
            (true, false)
        } else if options_match(&current_canonical, &canonical_options) {
            let line = format!(
                "{} is not dynamic and is already running; re-enabling in config",
                rl_plugin.name()
            );
            logger.log(&line, LogLevel::INFO).await?;
            (true, false)
        } else {
            let line = format!(
                "{} is not dynamic; updated options will take effect the next time the node starts",
                rl_plugin.name()
            );
            logger.log(&line, LogLevel::INFO).await?;
            (true, true)
        }
    } else if is_enabled_in_config
        && !plugin_manifest.is_dynamic()
        && options_match(&current_canonical, &canonical_options)
    {
        if !options_match(rl_plugin.saved_options(), &canonical_options) {
            rl_plugin.set_saved_options(canonical_options);
            write_metadata(rl_plugin).await?;
        }
        let line = if options.is_empty() && !reset_options {
            format!("{} is already enabled in config", rl_plugin.name())
        } else {
            format!(
                "{} is already enabled in config with the requested options",
                rl_plugin.name()
            )
        };
        logger.log(&line, LogLevel::INFO).await?;
        return Ok(EnableOutcome {
            changed: false,
            running: false,
            requires_restart: true,
        });
    } else if plugin_manifest.is_dynamic() {
        cln_start_plugin(
            plugin.clone(),
            rl_plugin.name(),
            &entry_path,
            canonical_options.clone(),
            logger,
        )
        .await?;
        (true, false)
    } else {
        let line = format!(
            "{} is not dynamic and will be started the next time the node starts",
            rl_plugin.name()
        );
        logger.log(&line, LogLevel::INFO).await?;
        (false, true)
    };

    match add_plugin_to_config(plugin.clone(), entry_path, parsed_options, plugin_manifest).await {
        Ok(()) => {
            if !options_match(rl_plugin.saved_options(), &canonical_options) {
                rl_plugin.set_saved_options(canonical_options);
                write_metadata(rl_plugin).await?;
            }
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

    Ok(EnableOutcome {
        changed: true,
        running,
        requires_restart,
    })
}

pub async fn update_disabled_plugin_options(
    rl_plugin: &mut RecklessPlugin,
    options: Vec<(String, Option<String>)>,
    reset_options: bool,
    logger: &mut RecklessLogger<'_>,
) -> Result<bool, anyhow::Error> {
    let entry_path = rl_plugin.get_entrypath()?;
    let plugin_manifest = get_plugin_manifest(&entry_path, logger).await?;
    let option_names: Vec<String> = plugin_manifest
        .options
        .iter()
        .map(|o| o.name.clone())
        .collect();
    if rl_plugin.known_options() != option_names.as_slice() {
        rl_plugin.set_known_options(option_names);
        write_metadata(rl_plugin).await?;
    }

    let current_options = rl_plugin.saved_options().to_vec();
    let (_parsed, canonical_options) = resolve_effective_options(
        &plugin_manifest,
        rl_plugin,
        &current_options,
        &options,
        reset_options,
        false,
        logger,
    )
    .await?;

    if options_match(&current_options, &canonical_options) {
        return Ok(false);
    }

    rl_plugin.set_saved_options(canonical_options);
    write_metadata(rl_plugin).await?;
    let line = format!("updated stored options for {}", rl_plugin.name());
    logger.log(&line, LogLevel::INFO).await?;
    Ok(true)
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

    let mut rl_plugin = match read_metadata(&plugin_name, &plugin_dir).await {
        Ok(p) => p,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::NotInstalled, logger));
        }
    };

    let disable_result = match disable_plugin(plugin.clone(), &mut rl_plugin, &mut logger).await {
        Ok(outcome) => DisableResult {
            plugin_name,
            running: outcome.running,
            requires_restart: outcome.requires_restart,
        },
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let response = DisableResponse::new(disable_result, logger);

    Ok(json!(response))
}

pub async fn disable_plugin(
    plugin: Plugin<PluginState>,
    rl_plugin: &mut RecklessPlugin,
    logger: &mut RecklessLogger<'_>,
) -> Result<DisableOutcome, anyhow::Error> {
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
    let mut still_running = false;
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
                still_running = true;
                let line = format!(
                    "{} is not dynamic and will be stopped the next time the node restarts",
                    rl_plugin.name()
                );
                logger.log(&line, LogLevel::INFO).await?;
            }
        }
    }

    let was_enabled_in_config = is_plugin_enabled_in_config(&plugin, &entry_path).await?;
    let old_options = remove_plugin_from_config(plugin.clone(), entry_path, option_names).await?;
    if (was_enabled_in_config || !old_options.is_empty())
        && !options_match(rl_plugin.saved_options(), &old_options)
    {
        rl_plugin.set_saved_options(old_options.clone());
        write_metadata(rl_plugin).await?;
    }

    let line = format!("{} disabled", rl_plugin.name());
    logger.log(&line, LogLevel::INFO).await?;

    Ok(DisableOutcome {
        old_options,
        running: still_running,
        requires_restart: still_running,
    })
}
