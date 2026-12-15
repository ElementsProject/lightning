use std::str::FromStr;

use anyhow::anyhow;
use cln_plugin::Plugin;
use cln_rpc::notifications::LogLevel;
use serde_json::json;
use tokio::{
    fs::{self, OpenOptions},
    io::AsyncWriteExt,
};
use url::Url;

use crate::{
    error::{RecklessErrorCode, rpc_error, to_rpc_error},
    structs::{PluginOrigin, PluginState, RecklessLogCommand, RecklessLogger, SourcesResponse},
    util::{init_plugin_repo, read_sources_file, repo_path_from_url},
};

pub async fn handle_source_list(
    plugin: Plugin<PluginState>,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Source, verbose);

    let (sources, _source_file) = match read_sources_file(&plugin).await {
        Ok(res) => res,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    let response = SourcesResponse::new(sources, logger);

    Ok(json!(response))
}

pub async fn handle_source_add(
    plugin: Plugin<PluginState>,
    target: String,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Source, verbose);

    let (mut sources, source_file) = match read_sources_file(&plugin).await {
        Ok(res) => res,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    let mut file_handle = match OpenOptions::new().append(true).open(source_file).await {
        Ok(f) => f,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(
                anyhow!(e),
                RecklessErrorCode::SourceError,
                logger,
            ));
        }
    };

    let add_source = match PluginOrigin::new(&target) {
        Ok(s) => s,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    for source in &sources {
        if source == &add_source {
            let line = format!("source {add_source} already exists");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            return Err(rpc_error(RecklessErrorCode::SourceError, line, logger));
        }
    }

    if let PluginOrigin::Url(url_str) = &add_source {
        let url = match Url::from_str(url_str) {
            Ok(u) => u,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                return Err(to_rpc_error(
                    anyhow!(e),
                    RecklessErrorCode::SourceError,
                    logger,
                ));
            }
        };
        if let Err(e) = init_plugin_repo(&plugin, url, true, &mut logger).await {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    }

    if let Err(e) = file_handle
        .write_all(format!("{add_source}\n").as_bytes())
        .await
    {
        logger.log(&e.to_string(), LogLevel::BROKEN).await?;
        return Err(to_rpc_error(
            anyhow!(e),
            RecklessErrorCode::SourceError,
            logger,
        ));
    }

    logger
        .log(&format!("added source {add_source}"), LogLevel::INFO)
        .await?;
    sources.push(add_source);

    let response = SourcesResponse::new(sources, logger);

    Ok(json!(response))
}

pub async fn handle_source_remove(
    plugin: Plugin<PluginState>,
    target: String,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Source, verbose);

    let (mut sources, source_file) = match read_sources_file(&plugin).await {
        Ok(res) => res,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    let del_source = match PluginOrigin::new(&target) {
        Ok(s) => s,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    if !sources.contains(&del_source) {
        let line = format!("source {target} not found");
        logger.log(&line, LogLevel::UNUSUAL).await?;
        return Err(rpc_error(RecklessErrorCode::SourceError, line, logger));
    }

    let contents = match fs::read_to_string(&source_file).await {
        Ok(c) => c,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(
                anyhow!(e),
                RecklessErrorCode::SourceError,
                logger,
            ));
        }
    };

    let mut kept = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && PluginOrigin::new(trimmed).is_ok_and(|o| o == del_source)
        {
            continue;
        }
        kept.push(line);
    }

    if let Err(e) = fs::write(&source_file, format!("{}\n", kept.join("\n"))).await {
        logger.log(&e.to_string(), LogLevel::BROKEN).await?;
        return Err(to_rpc_error(
            anyhow!(e),
            RecklessErrorCode::SourceError,
            logger,
        ));
    }

    sources.retain(|s| s != &del_source);
    let still_shares_repo_dir = match &del_source {
        PluginOrigin::Url(url_str) => Url::from_str(url_str)
            .ok()
            .and_then(|u| repo_path_from_url(&u).ok())
            .is_some_and(|del_repo| {
                sources.iter().any(|other| match other {
                    PluginOrigin::Url(other_url) => Url::from_str(other_url)
                        .ok()
                        .and_then(|u| repo_path_from_url(&u).ok())
                        .is_some_and(|other_repo| other_repo == del_repo),
                    PluginOrigin::LocalPath(_) => false,
                })
            }),
        PluginOrigin::LocalPath(_) => false,
    };
    if !still_shares_repo_dir {
        match remove_source(&plugin, &del_source, &mut logger).await {
            Ok(res) => res,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::BROKEN).await?;
                return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
            }
        }
    }
    logger
        .log(&format!("removed source {del_source}"), LogLevel::INFO)
        .await?;

    let response = SourcesResponse::new(sources, logger);

    Ok(json!(response))
}

pub async fn handle_source_refresh(
    plugin: Plugin<PluginState>,
    target: Option<String>,
    verbose: bool,
) -> Result<serde_json::Value, anyhow::Error> {
    let mut logger = RecklessLogger::new(&plugin, RecklessLogCommand::Source, verbose);

    let (sources, _source_file) = match read_sources_file(&plugin).await {
        Ok(res) => res,
        Err(e) => {
            logger.log(&e.to_string(), LogLevel::BROKEN).await?;
            return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
        }
    };

    let targets: Vec<PluginOrigin> = if let Some(target_str) = target {
        let requested = match PluginOrigin::new(&target_str) {
            Ok(s) => s,
            Err(e) => {
                logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
            }
        };
        let Some(matched) = sources.iter().find(|s| *s == &requested) else {
            let line = format!("source {target_str} not found");
            logger.log(&line, LogLevel::UNUSUAL).await?;
            return Err(rpc_error(RecklessErrorCode::SourceError, line, logger));
        };
        vec![matched.clone()]
    } else {
        sources.clone()
    };

    for source in &targets {
        match source {
            PluginOrigin::Url(url_str) => {
                let url = match Url::from_str(url_str) {
                    Ok(u) => u,
                    Err(e) => {
                        logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                        return Err(to_rpc_error(
                            anyhow!(e),
                            RecklessErrorCode::SourceError,
                            logger,
                        ));
                    }
                };
                if let Err(e) = init_plugin_repo(&plugin, url, true, &mut logger).await {
                    logger.log(&e.to_string(), LogLevel::UNUSUAL).await?;
                    return Err(to_rpc_error(e, RecklessErrorCode::SourceError, logger));
                }
                logger
                    .log(&format!("refreshed source {source}"), LogLevel::INFO)
                    .await?;
            }
            PluginOrigin::LocalPath(_) => {
                logger
                    .log(
                        &format!("local source {source} does not require refreshing"),
                        LogLevel::DEBUG,
                    )
                    .await?;
            }
        }
    }

    let response = SourcesResponse::new(sources, logger);

    Ok(json!(response))
}

async fn remove_source(
    plugin: &Plugin<PluginState>,
    target: &PluginOrigin,
    logger: &mut RecklessLogger<'_>,
) -> Result<(), anyhow::Error> {
    match target {
        PluginOrigin::LocalPath(_path) => {}
        PluginOrigin::Url(url_str) => {
            let url = Url::from_str(url_str)?;
            let repo_dir = plugin.state().reckless_dir.join(repo_path_from_url(&url)?);
            if !repo_dir.exists() {
                let line = format!("source directory never existed: {}", repo_dir.display());
                logger.log(&line, LogLevel::INFO).await?;
                return Ok(());
            }
            match fs::remove_dir_all(&repo_dir).await {
                Ok(()) => {
                    let line = format!("source directory removed: {}", repo_dir.display());
                    logger.log(&line, LogLevel::INFO).await?;
                }
                Err(e) => {
                    let line = format!(
                        "failed to remove source directory: {}: {}",
                        repo_dir.display(),
                        e
                    );
                    return Err(anyhow!(line));
                }
            }

            let owner_dir = repo_dir
                .parent()
                .ok_or_else(|| anyhow!("source repo has no owner directory"))?;

            match fs::read_dir(&owner_dir).await {
                Ok(mut entries) => {
                    if entries.next_entry().await?.is_none() {
                        let line = format!(
                            "also removing empty repository owner directory: {}",
                            owner_dir.display()
                        );
                        logger.log(&line, LogLevel::INFO).await?;
                        fs::remove_dir_all(owner_dir).await?;
                    }
                }
                Err(e) => {
                    let line = format!(
                        "could not read repository owner directory: {} {e}",
                        owner_dir.display()
                    );
                    logger.log(&line, LogLevel::UNUSUAL).await?;
                }
            }
        }
    }

    Ok(())
}
