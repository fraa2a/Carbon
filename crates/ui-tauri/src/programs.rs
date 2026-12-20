//! What a program file says about itself: its name and its icon.

use std::mem::size_of;
use std::os::windows::process::CommandExt;
use std::path::Path;

use serde::Serialize;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits, HBITMAP, HDC, ReleaseDC,
};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO, PrivateExtractIconsW};
use windows::core::HSTRING;

const ICON_SIZE: i32 = 48;

#[derive(Debug, Default, Serialize)]
pub struct Details {
    /// The name its maker gave it, e.g. `Google Chrome`. Empty when it has none.
    /// Any program can claim any name, so the path is always shown too.
    pub title: String,
    /// The icon as PNG bytes. Empty when it has none.
    pub icon: Vec<u8>,
}

pub fn details(path: &Path) -> Details {
    Details { title: description(path).unwrap_or_default(), icon: icon(path).unwrap_or_default() }
}

/// Opens the folder that holds `path` with the file selected, or the folder
/// alone when the file is gone.
pub fn show_in_folder(path: &Path) -> std::io::Result<()> {
    let mut explorer = std::process::Command::new("explorer.exe");
    if path.exists() {
        // Explorer wants the quotes after the comma, so they are written by
        // hand. A Windows path cannot hold a quote.
        explorer.raw_arg(format!("/select,\"{}\"", path.display()));
    } else {
        let folder = path.parent().filter(|p| p.is_dir()).ok_or(std::io::ErrorKind::NotFound)?;
        explorer.arg(folder);
    }
    explorer.spawn().map(drop)
}

fn description(path: &Path) -> Option<String> {
    let file = HSTRING::from(path.as_os_str());
    // SAFETY: the block is as large as Windows asked for, and what
    // VerQueryValueW points to lives inside it.
    unsafe {
        let size = GetFileVersionInfoSizeW(&file, None);
        if size == 0 {
            return None;
        }
        let mut block = vec![0_u8; size as usize];
        GetFileVersionInfoW(&file, None, size, block.as_mut_ptr().cast()).ok()?;
        let query = |key: &HSTRING| {
            let (mut value, mut len) = (std::ptr::null_mut(), 0_u32);
            let found = VerQueryValueW(block.as_ptr().cast(), key, &raw mut value, &raw mut len).as_bool();
            (found && !value.is_null() && len > 0).then_some((value, len as usize))
        };
        let (languages, bytes) = query(&HSTRING::from("\\VarFileInfo\\Translation"))?;
        if bytes < 4 {
            return None;
        }
        let language = languages.cast::<u16>();
        let key = format!("\\StringFileInfo\\{:04x}{:04x}\\FileDescription", *language, *language.add(1));
        let (text, chars) = query(&HSTRING::from(key))?;
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(text.cast::<u16>(), chars));
        let text = text.trim_end_matches('\0').trim();
        (!text.is_empty()).then(|| text.chars().take(60).collect())
    }
}

fn icon(path: &Path) -> Option<Vec<u8>> {
    let mut file = [0_u16; 260];
    for (slot, unit) in file[..259].iter_mut().zip(HSTRING::from(path.as_os_str()).iter()) {
        *slot = *unit;
    }
    let mut icons = [HICON::default()];
    // SAFETY: the name ends with a zero, and the icon is destroyed once read.
    unsafe {
        let found = PrivateExtractIconsW(&file, 0, ICON_SIZE, ICON_SIZE, Some(&mut icons), None, 0);
        if found != 1 || icons[0].is_invalid() {
            return None;
        }
        let pixels = icon_pixels(icons[0]);
        let _ = DestroyIcon(icons[0]);
        encode(&pixels?)
    }
}

/// The icon as RGBA rows, top row first.
///
/// # Safety
/// `icon` must be a live icon handle.
unsafe fn icon_pixels(icon: HICON) -> Option<Vec<u8>> {
    let mut info = ICONINFO::default();
    // SAFETY: both bitmaps GetIconInfo hands out are deleted below.
    unsafe {
        GetIconInfo(icon, &raw mut info).ok()?;
        let screen = GetDC(None);
        let color = bitmap_pixels(screen, info.hbmColor);
        let mask = bitmap_pixels(screen, info.hbmMask);
        ReleaseDC(None, screen);
        let _ = DeleteObject(info.hbmColor.into());
        let _ = DeleteObject(info.hbmMask.into());
        let mut pixels = color?;
        // Old icons have no alpha: their mask says what is see-through.
        let has_alpha = pixels.as_chunks::<4>().0.iter().any(|p| p[3] != 0);
        let mask = mask.unwrap_or_default();
        for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            pixel.swap(0, 2);
            if !has_alpha {
                pixel[3] = if mask.get(i * 4).is_some_and(|m| *m != 0) { 0 } else { 255 };
            }
        }
        Some(pixels)
    }
}

/// # Safety
/// Both handles must be live, or the bitmap null.
unsafe fn bitmap_pixels(screen: HDC, bitmap: HBITMAP) -> Option<Vec<u8>> {
    if bitmap.is_invalid() {
        return None;
    }
    let mut pixels = vec![0_u8; (ICON_SIZE * ICON_SIZE * 4) as usize];
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: ICON_SIZE,
            biHeight: -ICON_SIZE,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: the buffer holds ICON_SIZE rows of 32 bit pixels, as asked.
    let rows = unsafe {
        GetDIBits(screen, bitmap, 0, ICON_SIZE as u32, Some(pixels.as_mut_ptr().cast()), &raw mut info, DIB_RGB_COLORS)
    };
    (rows == ICON_SIZE).then_some(pixels)
}

fn encode(pixels: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, ICON_SIZE as u32, ICON_SIZE as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header().ok()?.write_image_data(pixels).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_windows_program() {
        let windows = std::env::var("SystemRoot").unwrap();
        let found = details(&Path::new(&windows).join("explorer.exe"));
        assert!(!found.title.is_empty());
        assert!(found.icon.starts_with(b"\x89PNG"));
    }
}
