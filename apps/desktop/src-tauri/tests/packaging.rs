//! Validate every native overlay against the pinned Tauri schema on any host.

use serde_json::{Value, json};
use std::path::Path;
use tauri::Config;

#[test]
fn native_bundle_configs_are_valid_and_use_existing_icons() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let base: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    for (platform, targets, extension) in [
        ("linux", json!(["deb", "appimage"]), ".png"),
        ("windows", json!(["msi", "nsis"]), ".ico"),
        ("macos", json!(["dmg"]), ".icns"),
    ] {
        let path = root.join(format!("tauri.{platform}.conf.json"));
        let overlay: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut merged = base.clone();
        let bundle = merged["bundle"].as_object_mut().unwrap();
        bundle.extend(overlay["bundle"].as_object().unwrap().clone());
        assert_eq!(bundle["targets"], targets);
        if platform == "windows" {
            assert_eq!(
                bundle["windows"]["webviewInstallMode"]["type"],
                "offlineInstaller"
            );
        }
        let config: Config = serde_json::from_value(merged).unwrap();
        assert!(config.bundle.active);
        assert!(config.bundle.icon.iter().any(|i| i.ends_with(extension)));
        for icon in config.bundle.icon {
            assert!(!std::fs::read(root.join(icon)).unwrap().is_empty());
        }
    }
}
