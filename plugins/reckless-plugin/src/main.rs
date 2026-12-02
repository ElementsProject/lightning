use std::{path::PathBuf, sync::Arc};

use clap::{CommandFactory, Parser};
use cln_plugin::{
    Builder, Plugin, RpcMethodBuilder,
    messages::NotificationTopic,
    options::{ConfigOption, Value as OptValue},
};
use cln_rpc::{ClnRpc, model::requests::ListconfigsRequest};
use serde_json::json;
use tokio::sync::Mutex;

use crate::structs::{RecklessArgs, RecklessCmd, SourceCmd};
use crate::{
    cmds::{
        enable::{handle_disable, handle_enable},
        install::{handle_install, handle_uninstall},
        list::{handle_list_available, handle_list_installed},
        source::{handle_source_add, handle_source_list, handle_source_remove},
        tip::handle_tip,
        update::handle_update,
    },
    error::{RecklessErrorCode, rpc_error_no_log, to_rpc_error_with_log},
    structs::PluginState,
};

mod cmds;
mod error;
mod installers;
mod structs;
mod util;

const RECKLESS_NOTIFICATION: &str = "reckless_log";
const RECKLESS_DIR_DESC: &str = "directory where reckless config, git repos and metadata are stored, \
    defaults to <lightning-dir>/reckless";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), anyhow::Error> {
    unsafe {
        std::env::set_var(
            "CLN_PLUGIN_LOG",
            "cln_plugin=info,cln_rpc=info,cln_reckless=trace,warn",
        );
    };

    log_panics::init();

    let github_redir = if cfg!(debug_assertions) {
        std::env::var("REDIR_GITHUB").ok()
    } else {
        None
    };

    let default_reckless_dir = std::env::current_dir()
        .ok()
        .and_then(|d| d.parent().map(|p| p.join("reckless")))
        .and_then(|p| p.to_str().map(str::to_owned));

    let builder = Builder::new(tokio::io::stdin(), tokio::io::stdout())
        .rpcmethod_from_builder(
            RpcMethodBuilder::new("reckless", reckless)
                .description("manage CLN plugins: install, uninstall, and configuration"),
        )
        .notification(NotificationTopic::new(RECKLESS_NOTIFICATION))
        .dynamic();
    let builder = if let Some(ref default_dir) = default_reckless_dir {
        builder.option(ConfigOption::new_str_with_default(
            "reckless-dir",
            default_dir,
            RECKLESS_DIR_DESC,
        ))
    } else {
        builder.option(ConfigOption::new_str_no_default(
            "reckless-dir",
            RECKLESS_DIR_DESC,
        ))
    };

    let Some(conf_plugin) = builder.configure().await? else {
        return Ok(());
    };

    let lightning_dir = PathBuf::from(&conf_plugin.configuration().lightning_dir);
    let mut rpc = match ClnRpc::new(lightning_dir.join(conf_plugin.configuration().rpc_file)).await
    {
        Ok(o) => o,
        Err(e) => {
            return conf_plugin
                .disable(&format!("could not establish RPC connection to CLN: {e}"))
                .await;
        }
    };

    let configs_resp = match rpc
        .call_typed(&ListconfigsRequest {
            config: Some("conf".to_owned()),
        })
        .await
    {
        Ok(o) => o,
        Err(e) => {
            return conf_plugin
                .disable(&format!("could not get listconfigs: {e}"))
                .await;
        }
    };
    let custom_cln_config = configs_resp
        .configs
        .conf
        .map(|cc| PathBuf::from(cc.value_str));

    let (cln_global_conf, cln_conf, cln_setconfig) = if let Some(custom_config) = custom_cln_config
    {
        let Some(conf_dir) = custom_config.parent() else {
            return conf_plugin
                .disable("`--conf` has no parent directory")
                .await;
        };
        let Some(conf_name) = custom_config.file_name().and_then(|f| f.to_str()) else {
            return conf_plugin.disable("`--conf` has no valid file name").await;
        };
        let setconfig = conf_dir.join(format!("{conf_name}.setconfig"));
        (None, custom_config, setconfig)
    } else {
        let Some(global_dir) = lightning_dir.parent() else {
            return conf_plugin
                .disable("`lightning-dir` has no parent directory")
                .await;
        };
        let global_config = Some(global_dir.join("config"));
        let network_config = lightning_dir.join("config");
        let setconfig_config = lightning_dir.join("config.setconfig");

        (global_config, network_config, setconfig_config)
    };

    let reckless_dir = match conf_plugin.option_str("reckless-dir") {
        Ok(Some(OptValue::String(dir))) => PathBuf::from(dir),
        Ok(None) => match lightning_dir.parent() {
            Some(parent) => parent.join("reckless"),
            None => {
                return conf_plugin
                    .disable("`lightning-dir` has no parent directory for default `reckless-dir`")
                    .await;
            }
        },
        Ok(Some(other)) => {
            return conf_plugin
                .disable(&format!(
                    "unexpected type for `reckless-dir` option: {other:?}"
                ))
                .await;
        }
        Err(e) => {
            return conf_plugin
                .disable(&format!("could not read `reckless-dir` option: {e}"))
                .await;
        }
    };

    let reckless_conf = reckless_dir.join(format!(
        "{}-reckless.conf",
        conf_plugin.configuration().network
    ));

    let state = PluginState {
        reckless_dir,
        cln_conf,
        cln_global_conf,
        cln_setconfig,
        reckless_conf,
        github_redir,
        rpc: Arc::new(Mutex::new(rpc)),
    };
    let plugin = conf_plugin.start(state).await?;

    plugin.join().await
}

async fn reckless(
    plugin: Plugin<PluginState>,
    args: serde_json::Value,
) -> Result<serde_json::Value, anyhow::Error> {
    let gather_args = structs::json_to_argv(&args).map_err(|e| {
        to_rpc_error_with_log(e, RecklessErrorCode::InvalidParams, Vec::new(), None)
    })?;

    let parsed = match RecklessArgs::try_parse_from(gather_args) {
        Ok(p) => p,
        Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => {
            return Ok(
                serde_json::json!({ "format-hint": "simple","result": e.render().to_string() }),
            );
        }
        Err(e) => {
            return Err(rpc_error_no_log(
                RecklessErrorCode::InvalidParams,
                e.render().to_string().replace('\n', " "),
            ));
        }
    };

    match parsed.command {
        Some(RecklessCmd::Install(args)) => {
            handle_install(plugin.clone(), args, parsed.verbose).await
        }
        Some(RecklessCmd::Uninstall(args)) => {
            handle_uninstall(plugin.clone(), args.target, parsed.verbose).await
        }
        Some(RecklessCmd::Listavailable(args)) => {
            handle_list_available(plugin.clone(), args.target, parsed.verbose).await
        }
        Some(RecklessCmd::Enable(args)) => {
            handle_enable(plugin.clone(), args, parsed.verbose).await
        }
        Some(RecklessCmd::Disable(args)) => {
            handle_disable(plugin.clone(), args.target, parsed.verbose).await
        }
        Some(RecklessCmd::Source(args)) => match args.subcommand {
            SourceCmd::List => handle_source_list(plugin.clone(), parsed.verbose).await,
            SourceCmd::Add(t) => handle_source_add(plugin.clone(), t.target, parsed.verbose).await,
            SourceCmd::Remove(t) => {
                handle_source_remove(plugin.clone(), t.target, parsed.verbose).await
            }
        },
        Some(RecklessCmd::Update(args)) => {
            handle_update(plugin.clone(), args, parsed.verbose).await
        }
        Some(RecklessCmd::Listinstalled) => {
            handle_list_installed(plugin.clone(), parsed.verbose).await
        }
        Some(RecklessCmd::Tip(args)) => handle_tip(plugin.clone(), args, parsed.verbose).await,
        None => Ok(json!({
            "format-hint": "simple",
            "result": RecklessArgs::command().render_help().to_string()
        })),
    }
}
