//! Typed access to the private Wolf management socket.
use crate::{RdpSystemOperation, Result, operations};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use uflinux_rds_common::{Config, config_file_path};

const SERVICE: &str = "uflinux-rds-moonlight";
const WOLF: &str = "/usr/libexec/uflinux-rds-wolf";
const SOCKET: &str = "/run/uflinux-rds-moonlight/wolf/control.sock";

pub async fn set_enabled(enabled: bool) -> Result<Value> {
    if enabled && !std::path::Path::new(WOLF).is_file() {
        return Err("The UFLinux Moonlight package is missing".into());
    }
    let path = config_file_path();
    let mut config = Config::load(&path).map_err(|error| error.to_string())?;
    config.moonlight.enabled = enabled;
    config.save(&path).map_err(|error| error.to_string())?;
    if enabled {
        operations::rc_update(&["add", SERVICE, "default"]).await?;
        operations::rc_service(&[SERVICE, "start"]).await?;
    } else {
        operations::rc_service(&[SERVICE, "stop"]).await?;
        operations::rc_update(&["del", SERVICE, "default"]).await?;
    }
    Ok(json!({"success": true}))
}

pub async fn execute(operation: &RdpSystemOperation) -> Result<Value> {
    let (path, body) = match operation {
        RdpSystemOperation::MoonlightStatus => {
            return gio::spawn_blocking(status)
                .await
                .map_err(|_| "Moonlight status failed".into());
        }
        RdpSystemOperation::MoonlightPin => ("/api/v1/uflinux/pin", Some(json!({}))),
        RdpSystemOperation::MoonlightPair { request, pin } => {
            if pin.len() != 4
                || !pin.bytes().all(|byte| byte.is_ascii_digit())
                || request.len() != 16
                || !request.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err("Enter the four-digit PIN shown by Moonlight".into());
            }
            (
                "/api/v1/pair/client",
                Some(json!({"pair_secret": request, "pin": pin})),
            )
        }
        RdpSystemOperation::MoonlightRevoke { client } => {
            if client.is_empty()
                || client.len() > 20
                || !client.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err("Invalid Moonlight client".into());
            }
            ("/api/v1/unpair/client", Some(json!({"client_id": client})))
        }
        RdpSystemOperation::MoonlightDisconnect { session } => {
            if session.parse::<u64>().is_err() {
                return Err("Invalid Moonlight session".into());
            }
            (
                "/api/v1/sessions/stop",
                Some(json!({"session_id": session})),
            )
        }
        _ => return Err("Unknown Moonlight operation".into()),
    };
    gio::spawn_blocking(move || request(path, body))
        .await
        .map_err(|_| "Moonlight request failed".to_owned())?
}

fn status() -> Value {
    let installed = std::path::Path::new(WOLF).is_file();
    let enabled = Config::load(&config_file_path()).is_ok_and(|config| config.moonlight.enabled);
    let mut status = json!({"installed": installed, "enabled": enabled, "listening": false});
    if enabled {
        if let Ok(clients) = request("/api/v1/clients", None) {
            status["sessions"] = roster();
            status["clients"] = clients["clients"].clone();
            status["listening"] = json!(true);
            if let Ok(pairing) = request("/api/v1/pair/pending", None) {
                status["pending"] = pairing["requests"].clone();
            }
        }
    }
    status
}

fn roster() -> Value {
    let Ok(result) = request("/api/v1/sessions", None) else {
        return json!([]);
    };
    let Some(sessions) = result["sessions"].as_array() else {
        return json!([]);
    };
    let Ok(dirs) = std::fs::read_dir("/run/uflinux-rds-moonlight") else {
        return json!([]);
    };
    let mut users = std::collections::BTreeMap::new();
    for dir in dirs.flatten() {
        if !dir.file_name().to_string_lossy().starts_with("session-")
            || !dir.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let path = dir.path();
        if let Ok(id) = std::fs::read_to_string(path.join("id")) {
            users.insert(id, std::fs::read_to_string(path.join("account")).ok());
        }
    }
    json!(
        sessions
            .iter()
            .filter_map(|session| {
                let id = session["session_id"].as_str()?;
                let user = users.get(id).and_then(|user| user.as_deref());
                let state = match user {
                    None => "login",
                    Some(_) if session["state"] == "connected" => "connected",
                    Some(_) => "disconnected",
                };
                Some(json!({"id": id, "username": user, "state": state}))
            })
            .collect::<Vec<_>>()
    )
}

fn request(path: &str, body: Option<Value>) -> Result<Value> {
    let mut socket = UnixStream::connect(SOCKET)
        .map_err(|error| format!("Moonlight is unavailable: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(750)))
        .map_err(|error| error.to_string())?;
    socket
        .set_write_timeout(Some(Duration::from_millis(750)))
        .map_err(|error| error.to_string())?;
    let method = if body.is_some() { "POST" } else { "GET" };
    let body = body.map(|value| value.to_string()).unwrap_or_default();
    write!(socket, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .map_err(|error| error.to_string())?;
    let mut incoming = BufReader::new(socket.take(1024 * 1024));
    let mut line = String::new();
    incoming
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    let ok = line.starts_with("HTTP/1.1 200 ") || line.starts_with("HTTP/1.0 200 ");
    let mut length = None;
    loop {
        line.clear();
        if incoming
            .read_line(&mut line)
            .map_err(|error| error.to_string())?
            == 0
        {
            return Err("Incomplete Wolf response".into());
        }
        if line == "\r\n" {
            break;
        }
        if let Some((key, content)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                length = content.trim().parse::<usize>().ok();
            }
        }
    }
    let mut body = vec![
        0;
        length
            .filter(|size| *size <= 1024 * 1024)
            .ok_or("Invalid Wolf response length")?
    ];
    incoming
        .read_exact(&mut body)
        .map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| "Invalid Wolf response")?;
    if ok && value["success"] == true {
        Ok(value)
    } else {
        Err(value["error"]
            .as_str()
            .unwrap_or("Wolf refused the request")
            .to_owned())
    }
}
