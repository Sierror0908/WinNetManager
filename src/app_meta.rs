use dashmap::DashMap;
use std::{
    ffi::c_void,
    ptr,
    sync::OnceLock,
};
use windows_sys::Win32::{
    Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
    },
    Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW},
    UI::{
        Shell::{ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON},
        WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO},
    },
};

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> i32;
    fn CoUninitialize();
}

const COINIT_APARTMENTTHREADED: u32 = 0x2;

unsafe fn read_unaligned_u16_vec(ptr: *const c_void, count: usize) -> Vec<u16> {
    let base = ptr as *const u8;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let lo = *base.add(i * 2);
        let hi = *base.add(i * 2 + 1);
        out.push(u16::from_le_bytes([lo, hi]));
    }
    out
}

static ICON_CACHE: OnceLock<DashMap<String, Option<Vec<u8>>>> = OnceLock::new();
static DESC_CACHE: OnceLock<DashMap<String, String>> = OnceLock::new();

fn icon_cache() -> &'static DashMap<String, Option<Vec<u8>>> {
    ICON_CACHE.get_or_init(DashMap::new)
}

fn desc_cache() -> &'static DashMap<String, String> {
    DESC_CACHE.get_or_init(DashMap::new)
}

/// Extract Windows FileDescription (or ProductName fallback) from an executable's VERSIONINFO resource.
pub fn get_friendly_app_name(full_path: &str) -> String {
    let trimmed = full_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let key = trimmed.to_ascii_lowercase();
    if let Some(hit) = desc_cache().get(&key) {
        return hit.clone();
    }
    let desc = query_file_description(trimmed).unwrap_or_default();
    if desc_cache().len() > 512 {
        desc_cache().clear();
    }
    desc_cache().insert(key, desc.clone());
    desc
}

fn query_file_description(path: &str) -> Option<String> {
    let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            path_w.as_ptr(),
            0,
            size,
            data.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        return None;
    }

    // Collect (lang, codepage) pairs from \VarFileInfo\Translation plus common Chinese/English fallbacks
    let mut pairs: Vec<(u16, u16)> = Vec::new();
    let trans_q: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();
    let mut ptr_out: *mut c_void = ptr::null_mut();
    let mut len_out: u32 = 0;
    if unsafe { VerQueryValueW(data.as_ptr() as *const c_void, trans_q.as_ptr(), &mut ptr_out, &mut len_out) } != 0
        && !ptr_out.is_null()
        && len_out >= 4
    {
        let count = (len_out as usize) / 4;
        let words = unsafe { read_unaligned_u16_vec(ptr_out, count * 2) };
        for i in 0..count {
            pairs.push((words[i * 2], words[i * 2 + 1]));
        }
    }
    pairs.push((0x0804, 0x04b0)); // zh-CN Unicode
    pairs.push((0x0409, 0x04b0)); // en-US Unicode
    pairs.push((0x0409, 0x04e4)); // en-US Windows-1252

    for field in ["FileDescription", "ProductName"] {
        for &(lang, cp) in &pairs {
            let sub: Vec<u16> = format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}\0")
                .encode_utf16()
                .collect();
            let mut val_ptr: *mut c_void = ptr::null_mut();
            let mut val_len: u32 = 0;
            if unsafe {
                VerQueryValueW(
                    data.as_ptr() as *const c_void,
                    sub.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                )
            } != 0
                && !val_ptr.is_null()
                && val_len > 1
            {
                let words = unsafe { read_unaligned_u16_vec(val_ptr, val_len as usize) };
                let end = words.iter().position(|&c| c == 0).unwrap_or(words.len());
                let text = String::from_utf16_lossy(&words[..end]).trim().to_string();
                if !text.is_empty() && !text.eq_ignore_ascii_case("TODO") {
                    return Some(text);
                }
            }
        }
    }
    None
}

/// Extract a 32x32 RGBA PNG icon from a Windows executable path (cached in memory).
pub fn get_exe_icon_png(full_path: &str) -> Option<Vec<u8>> {
    let trimmed = full_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let key = trimmed.to_ascii_lowercase();
    if let Some(hit) = icon_cache().get(&key) {
        return hit.clone();
    }
    let png = extract_icon_png_uncached(trimmed);
    if icon_cache().len() > 256 {
        icon_cache().clear();
    }
    icon_cache().insert(key, png.clone());
    png
}

fn extract_icon_png_uncached(path: &str) -> Option<Vec<u8>> {
    let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut large: HICON = ptr::null_mut();
    let extracted = unsafe { ExtractIconExW(path_w.as_ptr(), 0, &mut large, ptr::null_mut(), 1) };
    let hicon = if extracted > 0 && !large.is_null() {
        large
    } else {
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED) };
        let need_uninit = hr == 0 || hr == 1; // S_OK or S_FALSE
        let mut sfi: SHFILEINFOW = unsafe { std::mem::zeroed() };
        let res = unsafe {
            SHGetFileInfoW(
                path_w.as_ptr(),
                0,
                &mut sfi,
                std::mem::size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            )
        };
        if need_uninit {
            unsafe { CoUninitialize() };
        }
        if res == 0 || sfi.hIcon.is_null() {
            return None;
        }
        sfi.hIcon
    };

    let png = hicon_to_png(hicon);
    unsafe {
        DestroyIcon(hicon);
    }
    png
}

fn hicon_to_png(hicon: HICON) -> Option<Vec<u8>> {
    unsafe {
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) == 0 {
            return None;
        }
        let color_bmp = info.hbmColor;
        let mask_bmp = info.hbmMask;

        let result = (|| {
            if color_bmp.is_null() {
                return None;
            }
            let mut bm: BITMAP = std::mem::zeroed();
            if GetObjectW(
                color_bmp as *mut c_void,
                std::mem::size_of::<BITMAP>() as i32,
                &mut bm as *mut BITMAP as *mut c_void,
            ) == 0
            {
                return None;
            }
            let w = bm.bmWidth as usize;
            let h = bm.bmHeight.unsigned_abs() as usize;
            if w == 0 || h == 0 || w > 128 || h > 128 {
                return None;
            }

            let hdc = CreateCompatibleDC(ptr::null_mut());
            if hdc.is_null() {
                return None;
            }

            let mut bi: BITMAPINFO = std::mem::zeroed();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };

            let mut bgra = vec![0u8; w * h * 4];
            let got = GetDIBits(
                hdc,
                color_bmp,
                0,
                h as u32,
                bgra.as_mut_ptr() as *mut c_void,
                &mut bi,
                DIB_RGB_COLORS,
            );

            // Check if legacy icon has all-zero alpha channel; if so, derive alpha from hbmMask
            let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
            if got > 0 && !has_alpha && !mask_bmp.is_null() {
                let mut mask_bi: BITMAPINFO = std::mem::zeroed();
                mask_bi.bmiHeader = BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                };
                let mut mask_bgra = vec![0u8; w * h * 4];
                let got_m = GetDIBits(
                    hdc,
                    mask_bmp,
                    0,
                    h as u32,
                    mask_bgra.as_mut_ptr() as *mut c_void,
                    &mut mask_bi,
                    DIB_RGB_COLORS,
                );
                if got_m > 0 {
                    for i in 0..(w * h) {
                        // In Win32 icon mask, black (0) = opaque, white (255) = transparent
                        bgra[i * 4 + 3] = if mask_bgra[i * 4] == 0 { 255 } else { 0 };
                    }
                }
            }

            DeleteDC(hdc);
            if got == 0 {
                return None;
            }

            // Convert BGRA -> RGBA
            let mut rgba = Vec::with_capacity(w * h * 4);
            for px in bgra.chunks_exact(4) {
                rgba.push(px[2]);
                rgba.push(px[1]);
                rgba.push(px[0]);
                rgba.push(px[3]);
            }

            Some(encode_rgba_png(w as u32, h as u32, &rgba))
        })();

        if !color_bmp.is_null() {
            DeleteObject(color_bmp as *mut c_void);
        }
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp as *mut c_void);
        }
        result
    }
}

/// Pure-Rust zero-dependency RGBA PNG encoder using uncompressed zlib stored blocks.
/// Ideal for tiny 32x32 UI icons (~4.2 KB each, instant encoding, full alpha channel).
fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let stride = (width as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0); // Filter type 0 (None)
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }

    // Wrap raw scanlines in valid zlib stream with stored DEFLATE blocks (max 65535 bytes/block)
    let mut zlib = Vec::with_capacity(raw.len() + 32);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no dict, fastest
    let mut offset = 0usize;
    while offset < raw.len() {
        let remain = raw.len() - offset;
        let block_len = remain.min(65535);
        let is_final = offset + block_len >= raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len16 = block_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + block_len]);
        offset += block_len;
    }
    let adler = adler32(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    (s2 << 16) | s1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_produces_valid_signature_and_chunks() {
        let rgba = vec![0x10, 0xB9, 0x81, 0xFF, 0, 0, 0, 0, 255, 255, 255, 128, 0, 0, 255, 255];
        let png = encode_rgba_png(2, 2, &rgba);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.ends_with(b"IEND\xAE\x42\x60\x82"));
    }
}
