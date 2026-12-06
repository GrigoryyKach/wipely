//! Program icons: the first icon of the `DisplayIcon` file (or of the program's exe), as an egui image.

use eframe::egui::ColorImage;
use wipely::util::{expand_env, wide};

/// `spec` is a `DisplayIcon` value (`"C:\x\a.exe",0`) or a plain path.
pub fn load(spec: &str) -> Option<ColorImage> {
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::UI::Shell::ExtractIconExW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
    let spec = expand_env(spec.trim());
    let path = wipely::programs::icon_path(&spec)?;
    let index: i32 = spec.rsplit_once(',').and_then(|(_, n)| n.trim().trim_matches('"').parse().ok()).unwrap_or(0);
    let lower = path.to_lowercase();
    if !(lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".ico")) || !std::path::Path::new(&path).exists() {
        return None;
    }
    unsafe {
        let mut large: windows_sys::Win32::UI::WindowsAndMessaging::HICON = std::ptr::null_mut();
        let n = ExtractIconExW(wide(&path).as_ptr(), index, &mut large, std::ptr::null_mut(), 1);
        if n == 0 || large.is_null() {
            return None;
        }
        let mut info: ICONINFO = std::mem::zeroed();
        let mut out = None;
        if GetIconInfo(large, &mut info) != 0 && !info.hbmColor.is_null() {
            let mut bm: BITMAP = std::mem::zeroed();
            GetObjectW(info.hbmColor as _, std::mem::size_of::<BITMAP>() as i32, &mut bm as *mut _ as *mut _);
            let (w, h) = (bm.bmWidth, bm.bmHeight);
            if w > 0 && h > 0 && w <= 256 && h <= 256 {
                let mut bi: BITMAPINFO = std::mem::zeroed();
                bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
                bi.bmiHeader.biWidth = w;
                bi.bmiHeader.biHeight = -h;
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB;
                let dc = GetDC(std::ptr::null_mut());
                let mut px = vec![0u8; (w * h * 4) as usize];
                let ok = GetDIBits(dc, info.hbmColor, 0, h as u32, px.as_mut_ptr() as *mut _, &mut bi, DIB_RGB_COLORS);
                let mut mask = vec![0u8; (w * h * 4) as usize];
                let have_mask = !info.hbmMask.is_null() && {
                    let mut mbi = bi;
                    // The mask of a colour icon has the same size.
                    GetDIBits(dc, info.hbmMask, 0, h as u32, mask.as_mut_ptr() as *mut _, &mut mbi, DIB_RGB_COLORS) != 0
                };
                ReleaseDC(std::ptr::null_mut(), dc);
                if ok != 0 {
                    let has_alpha = px.chunks_exact(4).any(|p| p[3] != 0);
                    let mut rgba = Vec::with_capacity(px.len());
                    for (i, p) in px.chunks_exact(4).enumerate() {
                        let a = if has_alpha {
                            p[3]
                        } else if have_mask && mask[i * 4] != 0 {
                            0
                        } else {
                            255
                        };
                        rgba.extend_from_slice(&[p[2], p[1], p[0], a]);
                    }
                    out = Some(ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba));
                }
            }
        }
        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor as _);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask as _);
        }
        DestroyIcon(large);
        out
    }
}
