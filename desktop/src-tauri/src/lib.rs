use std::{
    net::{TcpStream, ToSocketAddrs},
    sync::Mutex,
    time::Duration,
};

use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager, RunEvent, WindowEvent,
};
use tauri_plugin_shell::{
    process::{CommandChild, CommandEvent},
    ShellExt,
};

struct BackendProcess(Mutex<Option<CommandChild>>);

fn backend_ready() -> bool {
    let address = ("127.0.0.1", 8000)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next());
    let Some(address) = address else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(500)) else {
        return false;
    };
    stream
        .set_read_timeout(Some(Duration::from_millis(700)))
        .ok();
    use std::io::{Read, Write};
    if stream
        .write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut response = String::new();
    stream.read_to_string(&mut response).is_ok() && response.contains("200 OK")
}

fn start_backend(app: &tauri::AppHandle) -> tauri::Result<()> {
    let (mut events, child) = app
        .shell()
        .sidecar("skillguard-backend")
        .map_err(|error| {
            let error: Box<dyn std::error::Error> = Box::new(error);
            tauri::Error::Setup(error.into())
        })?
        .args(["--desktop"])
        .env("SKILLGUARD_PARENT_PID", std::process::id().to_string())
        .spawn()
        .map_err(|error| {
            let error: Box<dyn std::error::Error> = Box::new(error);
            tauri::Error::Setup(error.into())
        })?;
    app.manage(BackendProcess(Mutex::new(Some(child))));

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = events.recv().await {
            if let CommandEvent::Terminated(payload) = event {
                let _ = handle.emit("backend-exited", payload);
                break;
            }
        }
    });

    let handle = app.clone();
    std::thread::spawn(move || {
        for _ in 0..120 {
            if backend_ready() {
                let _ = handle.emit("backend-ready", ());
                if let Some(window) = handle.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = handle.emit("backend-timeout", ());
        if let Some(window) = handle.get_webview_window("main") {
            let _ = window.show();
        }
    });
    Ok(())
}

fn stop_backend(app: &tauri::AppHandle) {
    if let Some(state) = app.try_state::<BackendProcess>() {
        if let Ok(mut process) = state.0.lock() {
            if let Some(child) = process.take() {
                let _ = child.kill();
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let window = app.get_webview_window("main").expect("main window");
            window.hide()?;
            start_backend(app.handle())?;

            let show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出 SkillGuard", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let icon = Image::from_bytes(include_bytes!("../icons/icon.png"))?;
            TrayIconBuilder::new()
                .icon(icon)
                .menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        .run(|app, event| {
            if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
                stop_backend(app);
            }
        });
}
