#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde_json::{json, Value};
use std::{collections::HashSet, os::windows::process::CommandExt, path::PathBuf, process::Command, sync::Mutex, time::Duration};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use tauri_plugin_autostart::ManagerExt as _;
use tauri_plugin_notification::NotificationExt as _;

const NO_WINDOW: u32 = 0x08000000;
const NETINFO: &str = include_str!("netinfo.ps1");
const SCAN: &str = include_str!("scan.ps1");

struct Store(Mutex<Value>, PathBuf);

fn defaults() -> Value {
    json!({"done":false,"net":true,"notify":true,"autostart":true,"push":false,"topic":"","home":{}})
}

/// Keeps only letters, digits and a few safe symbols, so values can never break out of a PowerShell string.
fn clean(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric() || " -_.:,".contains(*c)).collect()
}

fn ps(script: &str) -> Result<String, String> {
    let o = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn run_scan(full: bool, s: &Value) -> Result<String, String> {
    let b = |v: bool| if v { "$true" } else { "$false" };
    let net = s["net"].as_bool().unwrap_or(false);
    let h = |k: &str| clean(s["home"][k].as_str().unwrap_or(""));
    let script = format!(
        "$Full={};$Net={};$HomeSsid='{}';$HomeGw='{}';$HomeMac='{}';$HomeDns='{}'\n{}\n{}",
        b(full), b(net), h("ssid"), h("gw"), h("mac"), h("dns"), NETINFO, SCAN
    );
    ps(&script)
}

fn push(topic: &str, title: &str, body: &str) {
    if topic.len() < 8 || topic.len() > 64 || !topic.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return;
    }
    let text = format!("{}. {}", clean(title), clean(body));
    let _ = ps(&format!(
        "Invoke-RestMethod -Uri 'https://ntfy.sh/{}' -Method Post -Headers @{{Title='Harbor alert';Priority='high'}} -ContentType 'text/plain; charset=utf-8' -Body '{}'",
        topic, text
    ));
}

fn alert(app: &AppHandle, s: &Value, title: &str, body: &str) {
    if s["notify"].as_bool().unwrap_or(true) {
        let _ = app.notification().builder().title(title).body(body).show();
    }
    if s["push"].as_bool().unwrap_or(false) {
        push(s["topic"].as_str().unwrap_or(""), title, body);
    }
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Background watcher: keeps running when the window is closed (the app lives in the tray).
fn monitor(app: AppHandle) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut tick: u32 = 0;
    loop {
        let s = app.state::<Store>().0.lock().unwrap().clone();
        if s["done"].as_bool().unwrap_or(false) {
            if let Ok(out) = run_scan(tick % 45 == 0, &s) {
                if let Ok(v) = serde_json::from_str::<Value>(&out) {
                    let mut cur: HashSet<String> = HashSet::new();
                    for a in v["alerts"].as_array().cloned().unwrap_or_default() {
                        let k = a["key"].as_str().unwrap_or("").to_string();
                        let sev = a["sev"].as_str().unwrap_or("");
                        if k.is_empty() { continue; }
                        cur.insert(k.clone());
                        if (sev == "crit" || sev == "high") && !seen.contains(&k) {
                            alert(&app, &s, a["title"].as_str().unwrap_or("Harbor"), a["why"].as_str().unwrap_or(""));
                        }
                    }
                    seen = cur;
                    let _ = app.emit("scan-result", out);
                }
            }
            tick += 1;
        }
        std::thread::sleep(Duration::from_secs(20));
    }
}

#[tauri::command]
async fn scan(full: bool, st: State<'_, Store>) -> Result<String, String> {
    let s = st.0.lock().unwrap().clone();
    run_scan(full, &s)
}

#[tauri::command]
async fn network_info() -> Result<String, String> {
    ps(&format!("{}\n$ni | ConvertTo-Json -Compress", NETINFO))
}

#[tauri::command]
fn get_settings(st: State<'_, Store>) -> String {
    st.0.lock().unwrap().to_string()
}

#[tauri::command]
fn save_settings(app: AppHandle, st: State<'_, Store>, json: String) -> Result<(), String> {
    let v: Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    std::fs::write(&st.1, v.to_string()).map_err(|e| e.to_string())?;
    let al = app.autolaunch();
    if v["autostart"].as_bool().unwrap_or(false) { let _ = al.enable(); } else { let _ = al.disable(); }
    *st.0.lock().unwrap() = v;
    Ok(())
}

#[tauri::command]
async fn send_test(app: AppHandle, st: State<'_, Store>) -> Result<(), String> {
    let s = st.0.lock().unwrap().clone();
    alert(&app, &s, "Harbor test alert", "If you can read this, alerts are working.");
    Ok(())
}

/// Applies one fix. Only a fixed allow-list of actions is accepted; ids are validated.
#[tauri::command]
async fn fix(id: String) -> Result<String, String> {
    let (cmd, admin): (String, bool) = match id.as_str() {
        "firewall" => ("Set-NetFirewallProfile -All -Enabled True".into(), true),
        "defender" => ("Set-MpPreference -DisableRealtimeMonitoring $false".into(), true),
        "sigs" => ("Update-MpSignature".into(), false),
        "scan" => ("Start-MpScan -ScanType QuickScan".into(), false),
        "updates" => ("Start-Process ms-settings:windowsupdate".into(), false),
        "disconnect" => ("netsh wlan disconnect".into(), false),
        s if s.starts_with("kill:") => {
            let pid: u32 = s[5..].parse().map_err(|_| "bad pid".to_string())?;
            if pid <= 4 { return Err("protected process".into()); }
            (format!("Stop-Process -Id {} -Force", pid), false)
        }
        s if s.starts_with("block:") => {
            let ip: std::net::IpAddr = s[6..].parse().map_err(|_| "bad ip".to_string())?;
            (format!("New-NetFirewallRule -DisplayName 'Harbor block {0}' -Direction Outbound -RemoteAddress {0} -Action Block", ip), true)
        }
        _ => return Err("unknown fix".into()),
    };
    if !admin { return ps(&cmd); }
    let path = std::env::temp_dir().join("harbor_fix.ps1");
    std::fs::write(&path, &cmd).map_err(|e| e.to_string())?;
    let launcher = format!(
        "Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{}\"'",
        path.display()
    );
    let r = ps(&launcher);
    let _ = std::fs::remove_file(&path);
    r
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show(app)))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let path = dir.join("settings.json");
            let mut s = defaults();
            if let Ok(t) = std::fs::read_to_string(&path) {
                if let Ok(v) = serde_json::from_str::<Value>(&t) { s = v; }
            }
            app.manage(Store(Mutex::new(s), path));

            let open = MenuItem::with_id(app, "open", "Open Harbor", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit Harbor", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("Harbor is watching")
                .menu(&menu)
                .on_menu_event(|app, e| match e.id.as_ref() {
                    "open" => show(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, e| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                        show(tray.app_handle());
                    }
                })
                .build(app)?;

            if !std::env::args().any(|a| a == "--hidden") { show(app.handle()); }
            let h = app.handle().clone();
            std::thread::spawn(move || monitor(h));
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let _ = w.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![scan, network_info, get_settings, save_settings, send_test, fix])
        .run(tauri::generate_context!())
        .expect("failed to start Harbor");
}
