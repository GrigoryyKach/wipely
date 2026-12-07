//! NIMVORO shared module: interface icons from Lucide (https://lucide.dev, ISC licence, see
//! `assets/fonts/LICENSE-lucide.txt`).
//!
//! Copied byte for byte, together with `assets/fonts/lucide.ttf`, into every Rust (egui) tool of the suite.
//! The font is the official `lucide-static` 1.88.0 icon font cut down to the glyphs listed below by
//! `tools/subset_lucide.py` (which reads this very list). Nothing is drawn by hand and nothing is loaded
//! from the network. [`crate::theme`] registers the font next to the text fonts.
//!
//! The variants carry Lucide's own names in PascalCase (`trash-2` is `Trash2`). To add an icon: add a line
//! to the list (name and code point from `lucide-static/font/codepoints.json`), run the script, and copy the
//! module and the font into the other tools.
//!
//! ```ignore
//! lucide::paint(ui.painter(), Icon::Settings, rect.center(), 16.0, color);
//! ```

#![allow(dead_code)] // every app uses its own subset of the icons

use eframe::egui::{Align2, Color32, FontFamily, FontId, Painter, Pos2};

/// The font bytes (also used by [`crate::theme`] to register it).
pub const FONT: &[u8] = include_bytes!("../assets/fonts/lucide.ttf");

macro_rules! icons {
    ($($variant:ident = $cp:literal, $name:literal;)*) => {
        /// One Lucide icon.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Icon {
            $($variant),*
        }

        impl Icon {
            /// Every icon in the font.
            pub const ALL: &'static [Icon] = &[$(Icon::$variant),*];

            /// The code point in the Lucide font (a private-use character).
            pub const fn code_point(self) -> u32 {
                match self {
                    $(Icon::$variant => $cp),*
                }
            }

            /// The icon's name in Lucide, as in `lucide-static/icons/<name>.svg`.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Icon::$variant => $name),*
                }
            }
        }
    };
}

icons! {
    // Common actions
    Settings = 0xE154, "settings";
    X = 0xE1B2, "x";
    Trash2 = 0xE18E, "trash-2";
    Pencil = 0xE1F9, "pencil";
    Copy = 0xE09E, "copy";
    Plus = 0xE13D, "plus";
    Minus = 0xE11C, "minus";
    Search = 0xE151, "search";
    ExternalLink = 0xE0B9, "external-link";
    RefreshCw = 0xE145, "refresh-cw";
    ArrowLeft = 0xE048, "arrow-left";
    ArrowRight = 0xE049, "arrow-right";
    ArrowUp = 0xE04A, "arrow-up";
    ArrowDown = 0xE042, "arrow-down";
    ArrowUpDown = 0xE37D, "arrow-up-down";
    ArrowLeftRight = 0xE24A, "arrow-left-right";
    ArrowUpRight = 0xE04D, "arrow-up-right";
    Check = 0xE06C, "check";
    Repeat = 0xE146, "repeat";
    History = 0xE1F5, "history";
    Clock = 0xE087, "clock";
    Calendar = 0xE063, "calendar";
    Bell = 0xE059, "bell";
    Folder = 0xE0D7, "folder";
    Link = 0xE102, "link";
    List = 0xE106, "list";
    Maximize = 0xE112, "maximize";
    Minimize = 0xE11A, "minimize";
    RotateCw = 0xE149, "rotate-cw";
    RotateCcw = 0xE148, "rotate-ccw";
    // Chevrons
    ChevronLeft = 0xE06E, "chevron-left";
    ChevronRight = 0xE06F, "chevron-right";
    ChevronUp = 0xE070, "chevron-up";
    ChevronDown = 0xE06D, "chevron-down";
    ChevronsUpDown = 0xE211, "chevrons-up-down";
    // Status
    Flag = 0xE0D1, "flag";
    CalendarCheck = 0xE2B7, "calendar-check";
    Inbox = 0xE0F7, "inbox";
    GripVertical = 0xE0EB, "grip-vertical";
    CircleDashed = 0xE4B0, "circle-dashed";
    Circle = 0xE076, "circle";
    CircleDot = 0xE345, "circle-dot";
    CircleCheck = 0xE226, "circle-check";
    CircleX = 0xE084, "circle-x";
    CircleAlert = 0xE077, "circle-alert";
    CircleHelp = 0xE082, "circle-help";
    TriangleAlert = 0xE193, "triangle-alert";
    Info = 0xE0F9, "info";
    // Charts and lists
    ChartColumn = 0xE2A3, "chart-column";
    ChartPie = 0xE06B, "chart-pie";
    LayoutGrid = 0xE0FF, "layout-grid";
    Tag = 0xE17F, "tag";
    Hourglass = 0xE296, "hourglass";
    FolderInput = 0xE334, "folder-input";
    FolderOpen = 0xE247, "folder-open";
    Clipboard = 0xE085, "clipboard";
    FileText = 0xE0CC, "file-text";
    Activity = 0xE038, "activity";
    SlidersHorizontal = 0xE29A, "sliders-horizontal";
    // Camera, messages, drawing
    Headset = 0xE5BD, "headset";
    Camera = 0xE064, "camera";
    Send = 0xE152, "send";
    SendHorizontal = 0xE4F2, "send-horizontal";
    Move = 0xE121, "move";
    Pen = 0xE12F, "pen";
    Square = 0xE167, "square";
    PaintBucket = 0xE2E6, "paint-bucket";
    Type = 0xE198, "type";
    Undo2 = 0xE2A1, "undo-2";
    Download = 0xE0B2, "download";
    Upload = 0xE19E, "upload";
    Save = 0xE14D, "save";
    Crop = 0xE0AB, "crop";
    // Gamepad
    Gamepad2 = 0xE0DF, "gamepad-2";
    GamepadDirectional = 0xE69B, "gamepad-directional";
    Joystick = 0xE355, "joystick";
    CircleGauge = 0xE4E1, "circle-gauge";
    Rotate3d = 0xE2EA, "rotate-3d";
    Lightbulb = 0xE1C2, "lightbulb";
    Replace = 0xE3DB, "replace";
    ListVideo = 0xE2E2, "list-video";
    Layers = 0xE529, "layers";
    Keyboard = 0xE284, "keyboard";
    // Hardware
    Gauge = 0xE1BF, "gauge";
    Cpu = 0xE0A9, "cpu";
    Gpu = 0xE66A, "gpu";
    CircuitBoard = 0xE403, "circuit-board";
    MemoryStick = 0xE445, "memory-stick";
    HardDrive = 0xE0ED, "hard-drive";
    Volume2 = 0xE1AB, "volume-2";
    Globe = 0xE0E8, "globe";
    Wifi = 0xE1AE, "wifi";
    // Cleaning
    BrushCleaning = 0xE666, "brush-cleaning";
    PackageX = 0xE26A, "package-x";
    Archive = 0xE041, "archive";
    Radar = 0xE497, "radar";
    // Spares
    Eye = 0xE0BA, "eye";
    EyeOff = 0xE0BB, "eye-off";
    Play = 0xE13C, "play";
    Pause = 0xE12E, "pause";
    Star = 0xE176, "star";
    Heart = 0xE0F2, "heart";
    Funnel = 0xE0DC, "funnel";
    Ellipsis = 0xE0B6, "ellipsis";
    Lock = 0xE10B, "lock";
    House = 0xE0F5, "house";
}

impl Icon {
    /// The character that shows the icon in the `lucide` font family.
    pub fn glyph(self) -> char {
        char::from_u32(self.code_point()).unwrap_or('?')
    }
}

/// The font family the icons are drawn in; [`crate::theme`] registers it.
pub fn family() -> FontFamily {
    FontFamily::Name("lucide".into())
}

/// The font id for a `size` px icon.
pub fn font_id(size: f32) -> FontId {
    FontId::new(size, family())
}

/// Draws `icon` centred on `center` in a `size` x `size` box. Lucide is designed on a 24 grid with a 2 stroke,
/// so the line is `size / 12` thick at any size: 16 px for buttons and lists, up to 20 for big ones.
pub fn paint(painter: &Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    painter.text(center, Align2::CENTER_CENTER, icon.glyph(), font_id(size), color);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn be16(b: &[u8], o: usize) -> i32 {
        i16::from_be_bytes([b[o], b[o + 1]]) as i32
    }
    fn bu16(b: &[u8], o: usize) -> usize {
        u16::from_be_bytes([b[o], b[o + 1]]) as usize
    }
    fn be32(b: &[u8], o: usize) -> usize {
        u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize
    }
    fn table(f: &[u8], tag: &[u8; 4]) -> usize {
        let n = bu16(f, 4);
        (0..n).map(|i| 12 + i * 16).find(|&o| &f[o..o + 4] == tag).map(|o| be32(f, o + 8)).unwrap()
    }

    /// Glyph index of `cp` through the (3, 1) format 4 cmap subtable; 0 when absent.
    fn glyph_index(f: &[u8], cp: usize) -> usize {
        let cmap = table(f, b"cmap");
        for i in 0..bu16(f, cmap + 2) {
            let rec = cmap + 4 + i * 8;
            let sub = cmap + be32(f, rec + 4);
            if bu16(f, rec) == 3 && bu16(f, rec + 2) == 1 && bu16(f, sub) == 4 {
                let segs = bu16(f, sub + 6) / 2;
                let end = sub + 14;
                let start = end + segs * 2 + 2;
                let delta = start + segs * 2;
                let range = delta + segs * 2;
                for s in 0..segs {
                    if bu16(f, end + s * 2) >= cp {
                        if bu16(f, start + s * 2) > cp {
                            return 0;
                        }
                        let ro = bu16(f, range + s * 2);
                        let d = bu16(f, delta + s * 2);
                        let gid = if ro == 0 { cp } else { bu16(f, range + s * 2 + ro + (cp - bu16(f, start + s * 2)) * 2) };
                        return if gid == 0 { 0 } else { (gid + d) & 0xFFFF };
                    }
                }
            }
        }
        0
    }

    #[test]
    fn every_icon_has_its_own_glyph_in_the_font() {
        let f = FONT;
        let (head, loca) = (table(f, b"head"), table(f, b"loca"));
        let long_loca = be16(f, head + 50) != 0;
        let off = |g: usize| if long_loca { be32(f, loca + g * 4) } else { bu16(f, loca + g * 2) * 2 };
        let mut seen = HashSet::new();
        for ic in Icon::ALL {
            assert!(('\u{E000}'..='\u{F8FF}').contains(&ic.glyph()), "{ic:?} is not a private-use character");
            let g = glyph_index(f, ic.code_point() as usize);
            assert_ne!(g, 0, "{ic:?} ({}) has no glyph", ic.name());
            assert_ne!(off(g), off(g + 1), "{ic:?} ({}) has an empty glyph", ic.name());
            assert!(seen.insert(g), "{ic:?} shares its glyph");
        }
        assert_eq!(seen.len(), Icon::ALL.len());
    }

    #[test]
    fn code_points_and_names_are_unique() {
        let cps: HashSet<u32> = Icon::ALL.iter().map(|i| i.code_point()).collect();
        let names: HashSet<&str> = Icon::ALL.iter().map(|i| i.name()).collect();
        assert_eq!(cps.len(), Icon::ALL.len());
        assert_eq!(names.len(), Icon::ALL.len());
    }

    /// A renderer places a glyph at its left side bearing, so `lsb` must equal the outline's `xMin`
    /// (`tools/subset_lucide.py` sets it), and the advance stays 1000 so the icon is centred.
    #[test]
    fn font_side_bearings_match_the_outlines() {
        let f = FONT;
        let (head, hhea, hmtx, loca, glyf) = (table(f, b"head"), table(f, b"hhea"), table(f, b"hmtx"), table(f, b"loca"), table(f, b"glyf"));
        let long_loca = be16(f, head + 50) != 0;
        let metrics = bu16(f, hhea + 34);
        let glyphs = be32(f, table(f, b"maxp") + 4) >> 16;
        let mut checked = 0;
        for g in 0..glyphs {
            let off = |i: usize| if long_loca { be32(f, loca + i * 4) } else { bu16(f, loca + i * 2) * 2 };
            if off(g) == off(g + 1) {
                continue; // empty glyph (.notdef)
            }
            let x_min = be16(f, glyf + off(g) + 2);
            // Glyphs past `metrics` share the last advance and keep only their lsb, in a plain array after the metrics.
            let (adv, lsb) = if g < metrics {
                (bu16(f, hmtx + g * 4) as i32, be16(f, hmtx + g * 4 + 2))
            } else {
                (bu16(f, hmtx + (metrics - 1) * 4) as i32, be16(f, hmtx + metrics * 4 + (g - metrics) * 2))
            };
            assert_eq!(lsb, x_min, "glyph {g}");
            assert_eq!(adv, 1000, "glyph {g}");
            checked += 1;
        }
        assert_eq!(checked, Icon::ALL.len(), "the font holds glyphs that are not in the list");
    }
}
