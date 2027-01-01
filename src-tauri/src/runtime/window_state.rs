//! Window state persistence and multi-monitor / negative-coordinate / DPI clamping.
//! Requirements: WIN-001..016, WST-001..014, F-18.

use serde::{Deserialize, Serialize};

pub const MIN_LOGICAL_WIDTH: i32 = 800;
pub const MIN_LOGICAL_HEIGHT: i32 = 600;
pub const DEFAULT_LOGICAL_WIDTH: i32 = 1200;
pub const DEFAULT_LOGICAL_HEIGHT: i32 = 780;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedWindowState {
    pub normal_bounds: Rect,
    pub maximized: bool,
    pub sidebar_collapsed: bool,
    pub last_page: String,
    pub monitor_id: Option<String>,
}

impl Default for SavedWindowState {
    fn default() -> Self {
        Self {
            normal_bounds: Rect {
                x: 80,
                y: 60,
                width: DEFAULT_LOGICAL_WIDTH,
                height: DEFAULT_LOGICAL_HEIGHT,
            },
            maximized: false,
            sidebar_collapsed: false,
            last_page: "overview".to_string(),
            monitor_id: None,
        }
    }
}

/// Clamps `desired` normal window bounds into the best matching available monitor work area.
/// Supports negative coordinates on left/top secondary monitors (WST-005), monitor disconnect
/// fallback (WST-006), and small work areas below 800x600 (WST-004, WST-010).
pub fn clamp_bounds_to_monitors(desired: Rect, work_areas: &[Rect]) -> Rect {
    if work_areas.is_empty() {
        return Rect {
            x: 0,
            y: 0,
            width: desired.width.max(MIN_LOGICAL_WIDTH),
            height: desired.height.max(MIN_LOGICAL_HEIGHT),
        };
    }

    // Choose monitor with largest intersection area (or primary monitor[0] if disconnected)
    let target = work_areas
        .iter()
        .copied()
        .max_by_key(|wa| intersection_area(desired, *wa))
        .unwrap_or(work_areas[0]);

    let chosen = if intersection_area(desired, target) > 0 {
        target
    } else {
        work_areas[0]
    };

    let min_w = MIN_LOGICAL_WIDTH.min(chosen.width.max(320));
    let min_h = MIN_LOGICAL_HEIGHT.min(chosen.height.max(240));
    let width = desired.width.clamp(min_w, chosen.width.max(min_w));
    let height = desired.height.clamp(min_h, chosen.height.max(min_h));

    let max_x = chosen.x + (chosen.width - width).max(0);
    let max_y = chosen.y + (chosen.height - height).max(0);
    let x = desired.x.clamp(chosen.x, max_x);
    let y = desired.y.clamp(chosen.y, max_y);

    Rect {
        x,
        y,
        width,
        height,
    }
}

fn intersection_area(a: Rect, b: Rect) -> i64 {
    let x1 = a.x.max(b.x);
    let y1 = a.y.max(b.y);
    let x2 = (a.x + a.width).min(b.x + b.width);
    let y2 = (a.y + a.height).min(b.y + b.height);
    if x2 <= x1 || y2 <= y1 {
        0
    } else {
        (x2 - x1) as i64 * (y2 - y1) as i64
    }
}

pub fn sanitize_last_page(page: &str) -> String {
    match page {
        "overview" | "session" | "historical" | "incidents" | "datasets" | "storage"
        | "settings" => page.to_string(),
        _ => "overview".to_string(),
    }
}
