//! Regenerate the desktop assets from the 1024 px shield with Tauri CLI.
use ico::{IconDir, IconDirEntry};
use std::{fs, io, path::Path, process::Command};

fn main() -> io::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let icons = root.join("icons");
    let generated = root.join("target/generated-icons");
    let status = Command::new("cargo")
        .current_dir(root)
        .args(["tauri", "icon", "icons/source.svg", "--output"])
        .arg(&generated)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("cargo tauri icon failed"));
    }

    // Tauri 2.13 emits PNG-only ICOs. Keep a DIB at 32 px for Windows
    // consumers that cannot load PNG-compressed icon resources.
    let source = IconDir::read(fs::File::open(generated.join("icon.ico"))?)?;
    let mut windows = IconDir::new(source.resource_type());
    for entry in source.entries() {
        windows.add_entry(if entry.width() == 32 {
            IconDirEntry::encode_as_bmp(&entry.decode()?)?
        } else {
            entry.clone()
        });
    }
    let mut bytes = Vec::new();
    windows.write(&mut bytes)?;
    fs::write(icons.join("icon.ico"), bytes)?;
    for name in [
        "32x32.png",
        "128x128.png",
        "128x128@2x.png",
        "icon.png",
        "icon.icns",
    ] {
        fs::copy(generated.join(name), icons.join(name))?;
    }
    Ok(())
}
