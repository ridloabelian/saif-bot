use clap::ValueEnum;
use serde::Serialize;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePlatform {
    Systemd,
    Launchd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceRenderOptions {
    pub binary_path: PathBuf,
    pub saif_bot_home: PathBuf,
    pub web_bind: String,
    pub mesh_bind: Option<String>,
    pub trust_tailscale_header: bool,
    pub node_id: Option<String>,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TailscaleServePlan {
    pub target_url: String,
    pub enable_cmd: Vec<String>,
    pub status_cmd: Vec<String>,
    pub reset_cmd: Vec<String>,
}

/// Render a hardened `systemd --user` service unit for Linux nodes.
pub fn render_systemd_unit(opts: &ServiceRenderOptions) -> String {
    let bin = systemd_arg(&opts.binary_path.to_string_lossy());
    let home = opts.saif_bot_home.to_string_lossy().replace('"', "\\\"");
    let home_arg = systemd_arg(&opts.saif_bot_home.to_string_lossy());

    let mut exec_parts = vec![
        bin,
        "--home".to_string(),
        home_arg,
        "daemon".to_string(),
        "--bind".to_string(),
        systemd_arg(&opts.web_bind),
    ];
    if opts.trust_tailscale_header {
        exec_parts.push("--trust-tailscale-header".to_string());
    }
    if let Some(mb) = &opts.mesh_bind {
        exec_parts.push("--mesh-bind".to_string());
        exec_parts.push(systemd_arg(mb));
    }
    if let Some(nid) = &opts.node_id {
        exec_parts.push("--node-id".to_string());
        exec_parts.push(systemd_arg(nid));
    }
    let exec_start = exec_parts.join(" ");

    format!(
        "[Unit]\n\
         Description=SAIF-Bot Control Plane (SAIF Pilar 5)\n\
         After=network-online.target tailscaled.service\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         Environment=\"SAIF_BOT_HOME={home}\"\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         UMask=0077\n\
         LimitNOFILE=65536\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Render a valid macOS `launchd` `.plist` user agent definition (`LaunchAgents`).
pub fn render_launchd_plist(opts: &ServiceRenderOptions) -> String {
    let home_str = opts.saif_bot_home.to_string_lossy();
    let stdout_log = opts.saif_bot_home.join("logs").join("saif-bot.out.log");
    let stderr_log = opts.saif_bot_home.join("logs").join("saif-bot.err.log");

    let mut args = vec![
        opts.binary_path.to_string_lossy().into_owned(),
        "--home".to_string(),
        home_str.into_owned(),
        "daemon".to_string(),
        "--bind".to_string(),
        opts.web_bind.clone(),
    ];
    if opts.trust_tailscale_header {
        args.push("--trust-tailscale-header".to_string());
    }
    if let Some(mb) = &opts.mesh_bind {
        args.push("--mesh-bind".to_string());
        args.push(mb.clone());
    }
    if let Some(nid) = &opts.node_id {
        args.push("--node-id".to_string());
        args.push(nid.clone());
    }

    let args_xml: String = args
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{label}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
         {args_xml}\
           </array>\n\
           <key>EnvironmentVariables</key>\n\
           <dict>\n\
             <key>SAIF_BOT_HOME</key>\n\
             <string>{home_escaped}</string>\n\
             <key>PATH</key>\n\
             <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>\n\
           </dict>\n\
           <key>RunAtLoad</key>\n\
           <true/>\n\
           <key>KeepAlive</key>\n\
           <true/>\n\
           <key>StandardOutPath</key>\n\
           <string>{stdout_escaped}</string>\n\
           <key>StandardErrorPath</key>\n\
           <string>{stderr_escaped}</string>\n\
         </dict>\n\
         </plist>\n",
        label = xml_escape(&opts.label),
        home_escaped = xml_escape(&opts.saif_bot_home.to_string_lossy()),
        stdout_escaped = xml_escape(&stdout_log.to_string_lossy()),
        stderr_escaped = xml_escape(&stderr_log.to_string_lossy()),
    )
}

/// Build validated `tailscale serve` CLI commands exposing the local Web/PWA loopback listener over HTTPS.
pub fn build_tailscale_serve_plan(web_bind: &str) -> Result<TailscaleServePlan, String> {
    let addr: SocketAddr = web_bind
        .trim()
        .parse()
        .map_err(|e| format!("invalid --web-bind address '{web_bind}': {e}"))?;
    let target_url = format!("http://{addr}");
    Ok(TailscaleServePlan {
        enable_cmd: vec![
            "tailscale".to_string(),
            "serve".to_string(),
            "--bg".to_string(),
            target_url.clone(),
        ],
        status_cmd: vec![
            "tailscale".to_string(),
            "serve".to_string(),
            "status".to_string(),
            "--json".to_string(),
        ],
        reset_cmd: vec![
            "tailscale".to_string(),
            "serve".to_string(),
            "reset".to_string(),
        ],
        target_url,
    })
}

fn systemd_arg(raw: &str) -> String {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.to_string()
    }
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_systemd_unit() {
        let unit = render_systemd_unit(&ServiceRenderOptions {
            binary_path: PathBuf::from("/home/ridlo/.local/bin/saif-bot"),
            saif_bot_home: PathBuf::from("/home/ridlo/.saif-bot"),
            web_bind: "127.0.0.1:7421".into(),
            mesh_bind: Some("100.85.55.67:7420".into()),
            trust_tailscale_header: true,
            node_id: Some("saif-group".into()),
            label: "com.ridlo.saif-bot".into(),
        });
        assert!(unit.contains("After=network-online.target tailscaled.service"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("PrivateTmp=true"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("LimitNOFILE=65536"));
        assert!(unit.contains("--mesh-bind 100.85.55.67:7420"));
        assert!(unit.contains("--trust-tailscale-header"));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn renders_launchd_plist_and_escapes_xml() {
        let plist = render_launchd_plist(&ServiceRenderOptions {
            binary_path: PathBuf::from("/usr/local/bin/saif-bot"),
            saif_bot_home: PathBuf::from("/Users/ridlo/A&B <home>"),
            web_bind: "127.0.0.1:7421".into(),
            mesh_bind: None,
            trust_tailscale_header: false,
            node_id: None,
            label: "com.ridlo.saif-bot&test".into(),
        });
        assert!(plist.contains("com.ridlo.saif-bot&amp;test"));
        assert!(plist.contains("/Users/ridlo/A&amp;B &lt;home&gt;"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn builds_and_validates_tailscale_serve_plan() {
        let plan = build_tailscale_serve_plan("127.0.0.1:7421").unwrap();
        assert_eq!(plan.target_url, "http://127.0.0.1:7421");
        assert_eq!(
            plan.enable_cmd,
            vec!["tailscale", "serve", "--bg", "http://127.0.0.1:7421"]
        );
        assert!(build_tailscale_serve_plan("not-an-addr").is_err());
    }
}
