//! Deterministic 32x32 RGBA system-tray traffic-light icons (zero runtime image-decoding I/O).

use localshield_desktop::TrayStatus;
use tauri::image::Image;

/// Edge length (in pixels) of generated square RGBA system-tray icons.
pub const TRAY_ICON_SIZE: u32 = 32;

/// Returns the traffic-light RGBA color corresponding to `status`.
pub const fn status_color(status: TrayStatus) -> [u8; 4] {
    match status {
        TrayStatus::Active => [34, 197, 94, 255], // Emerald green (#22c55e)
        TrayStatus::Blocked => [245, 158, 11, 255], // Amber orange (#f59e0b)
        TrayStatus::Paused => [148, 163, 184, 255], // Slate gray (#94a3b8)
        TrayStatus::Error => [239, 68, 68, 255],  // Crimson red (#ef4444)
    }
}

/// Renders a crisp 32x32 RGBA shield icon with a centered traffic-light indicator for `status`.
pub fn tray_icon_rgba(status: TrayStatus) -> Vec<u8> {
    let size = TRAY_ICON_SIZE as usize;
    let mut buf = vec![0u8; size * size * 4];
    let dot_color = status_color(status);
    let border_color: [u8; 4] = [56, 189, 248, 255]; // Sky accent (#38bdf8)
    let body_color: [u8; 4] = [15, 23, 42, 255]; // Deep slate (#0f172a)

    let denom = (size - 1) as f32;
    let half = (size as f32) / 2.0;
    let center = denom / 2.0;

    for y in 0..size {
        let ny = ((y as f32) / denom) * 2.0 - 1.0;
        for x in 0..size {
            let nx = ((x as f32) - center) / half;
            let mut in_shield = false;
            let mut is_border = false;

            if (-0.84..=0.90).contains(&ny) {
                if ny < -0.58 {
                    let half_w = 0.80_f32;
                    let ratio = nx.abs() / half_w;
                    let top_edge = -0.84 + 0.14 * ratio * ratio;
                    if nx.abs() <= half_w && ny >= top_edge {
                        in_shield = true;
                        if (ny - top_edge) < 0.12 || (half_w - nx.abs()) < 0.12 {
                            is_border = true;
                        }
                    }
                } else if ny <= 0.05 {
                    let half_w = 0.80_f32;
                    if nx.abs() <= half_w {
                        in_shield = true;
                        if (half_w - nx.abs()) < 0.12 {
                            is_border = true;
                        }
                    }
                } else {
                    let t = (ny - 0.05) / (0.90 - 0.05);
                    let half_w = 0.80 * (1.0 - t * t);
                    if nx.abs() <= half_w {
                        in_shield = true;
                        if (half_w - nx.abs()) < 0.14 || (0.90 - ny) < 0.12 {
                            is_border = true;
                        }
                    }
                }
            }

            if in_shield {
                let dy = ny - 0.02;
                let dist_sq = nx * nx + dy * dy;
                let pixel = if dist_sq <= 0.34 * 0.34 {
                    dot_color
                } else if is_border {
                    border_color
                } else {
                    body_color
                };
                let offset = (y * size + x) * 4;
                buf[offset..offset + 4].copy_from_slice(&pixel);
            }
        }
    }

    buf
}

/// Builds an owned [`tauri::image::Image`] suitable for `TrayIcon::set_icon`.
pub fn tray_icon_image(status: TrayStatus) -> Image<'static> {
    Image::new_owned(tray_icon_rgba(status), TRAY_ICON_SIZE, TRAY_ICON_SIZE)
}
