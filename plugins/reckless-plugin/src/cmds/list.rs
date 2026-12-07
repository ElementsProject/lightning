use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;
use tokio::fs;

use crate::{
    error::{RecklessErrorCode, to_rpc_error},
    structs::{
        ListavailableResponse, ListavailableResult, ListinstalledResponse, ListinstalledResult,
        PluginState, RecklessLogCommand, RecklessLogger, RecklessPlugin,
    },
    util::{
        active_lines_enable_plugin, active_lines_plugin_options, cln_list_plugin_entries,
        list_available_plugins, list_plugin_tags, matching_running_plugins,
        read_active_config_lines, read_metadata,
    },
};

pub async fn handle_list_available(
    plugin: Plugin<PluginState>,
    target: Option<String>,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Listavailable, verbose);
    if let Some(ref target_name) = target {
        logger.set_plugin_name(Some(target_name.clone()));
    }

    let discovered = match list_available_plugins(&plugin, target, &mut logger).await {
        Ok(o) => o,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    let installed_names: HashSet<String> = match list_installed(plugin.clone()).await {
        Ok(map) => map.into_keys().collect(),
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let mut tag_cache: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut listavailable_results = Vec::with_capacity(discovered.len());
    for entry in discovered {
        let installed = installed_names.contains(entry.plugin.name());
        let tags = if entry.plugin.is_local_path() {
            Vec::new()
        } else {
            list_plugin_tags(
                entry.plugin.origin_plugin_path(),
                entry.plugin.origin_repo_path(),
                &mut tag_cache,
            )
            .await
        };
        listavailable_results.push(ListavailableResult::new(
            entry.plugin,
            installed,
            entry.missing_tool,
            entry.unavailable_reason,
            tags,
        ));
    }

    let response = ListavailableResponse::new(listavailable_results, logger);

    Ok(json!(response))
}

pub async fn handle_list_installed(
    plugin: Plugin<PluginState>,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Listinstalled, verbose);
    let mut listinstalled_results = Vec::new();

    let installed = match list_installed(plugin.clone()).await {
        Ok(i) => i,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let running_plugins = match cln_list_plugin_entries(plugin.clone()).await {
        Ok(p) => p,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let active_config_lines = match read_active_config_lines(&plugin).await {
        Ok(lines) => lines,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };

    let mut installed_entries: Vec<(String, RecklessPlugin)> = installed.into_iter().collect();
    installed_entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (plugin_name, rl_plugin) in installed_entries {
        let entry_path = rl_plugin.get_entrypath().ok();
        let enabled = active_lines_enable_plugin(
            &active_config_lines,
            rl_plugin.path(),
            entry_path.as_deref(),
        );
        let running =
            matching_running_plugins(&running_plugins, rl_plugin.path(), entry_path.as_deref())
                .iter()
                .any(|p| p.active);
        let options = active_lines_plugin_options(&active_config_lines, rl_plugin.known_options());

        let li_res = ListinstalledResult::new(rl_plugin, plugin_name, enabled, running, options);
        listinstalled_results.push(li_res);
    }

    let legacy = match legacy_installs(&plugin.state().reckless_dir).await {
        Ok(l) => l,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::Internal, logger));
        }
    };
    for plugin_name in legacy {
        let dir = plugin.state().reckless_dir.join(&plugin_name);
        let line = format!(
            "{plugin_name} was installed by the old python reckless, which is no longer \
            supported. Delete the directory {} and remove any line in {} that starts with \
            `plugin={}/` or `disable-plugin={}/`.",
            dir.display(),
            plugin.state().reckless_conf.display(),
            dir.display(),
            dir.display(),
        );
        logger.log(&line, LogLevel::UNUSUAL).await?;
    }

    let response = ListinstalledResponse::new(listinstalled_results, logger);

    Ok(json!(response))
}

pub async fn list_installed(
    plugin: Plugin<PluginState>,
) -> Result<HashMap<String, RecklessPlugin>, anyhow::Error> {
    let mut result: HashMap<String, RecklessPlugin> = HashMap::new();
    if !plugin.state().reckless_dir.exists() {
        return Ok(result);
    }
    let mut entries = fs::read_dir(&plugin.state().reckless_dir).await?;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if file_type.is_file() {
            continue;
        }
        let plugin_name = entry.file_name().to_string_lossy().to_string();
        if let Ok(rl_plugin) = read_metadata(&plugin_name, &entry.path()).await {
            result.insert(plugin_name, rl_plugin);
        }
    }

    Ok(result)
}

async fn legacy_installs(reckless_dir: &Path) -> Result<Vec<String>, anyhow::Error> {
    let mut result = Vec::new();
    if !reckless_dir.exists() {
        return Ok(result);
    }
    let mut entries = fs::read_dir(reckless_dir).await?;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(file_type) = entry.file_type().await else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join(".metadata").is_file() && !path.join(".metadata.json").exists() {
            result.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    Ok(result)
}
