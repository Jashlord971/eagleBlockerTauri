use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine;
use once_cell::sync::Lazy;
use serde::Serialize;

const OWN_EXE: &str = "eagleblocker.exe";
const MAX_DEPTH: usize = 6;
const MAX_SHORTCUTS: usize = 4000;

const SKIPPED_FOLDERS: [&str; 8] = [
    "startup",
    "accessories",
    "administrative tools",
    "windows accessories",
    "windows administrative tools",
    "windows powershell",
    "windows system",
    "windows tools",
];

const SKIPPED_NAME_PARTS: [&str; 16] = [
    "uninstall",
    "readme",
    "read me",
    "release notes",
    "documentation",
    "license",
    "user manual",
    "user guide",
    "website",
    "web site",
    "online help",
    "help file",
    "redistributable",
    "runtime",
    "sdk",
    "what's new",
];

const SKIPPED_PATH_PARTS: [&str; 4] = ["\\windows\\", "\\windowsapps\\", "\\system32\\", "\\syswow64\\"];

static ICONS: Lazy<Mutex<HashMap<String, Option<String>>>> = Lazy::new(|| Mutex::new(HashMap::new()));

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub display_name: String,
    pub process_name: String,
    #[serde(skip_serializing)]
    pub path: String,
    pub icon: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Shortcut {
    pub name: String,
    pub folder: String,
    pub target: String,
}

pub fn is_user_app(shortcut: &Shortcut) -> bool {
    let target = shortcut.target.trim();
    let lower_target = target.to_lowercase();
    if !lower_target.ends_with(".exe") {
        return false;
    }
    let with_edges = format!("\\{}", lower_target.trim_start_matches('\\'));
    if SKIPPED_PATH_PARTS.iter().any(|part| with_edges.contains(part)) {
        return false;
    }
    if exe_name(target).to_lowercase() == OWN_EXE {
        return false;
    }
    let name = shortcut.name.to_lowercase();
    if name.trim().is_empty() || SKIPPED_NAME_PARTS.iter().any(|part| name.contains(part)) {
        return false;
    }
    let folder = shortcut.folder.to_lowercase();
    !folder
        .split(['\\', '/'])
        .any(|segment| SKIPPED_FOLDERS.contains(&segment.trim()))
}

pub fn exe_name(target: &str) -> String {
    Path::new(target.trim())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_string()
}

pub fn pick_apps(shortcuts: Vec<Shortcut>) -> Vec<InstalledApp> {
    let mut apps: Vec<InstalledApp> = shortcuts
        .into_iter()
        .filter(is_user_app)
        .map(|shortcut| InstalledApp {
            process_name: exe_name(&shortcut.target),
            display_name: shortcut.name.trim().to_string(),
            path: shortcut.target.trim().to_string(),
            icon: None,
        })
        .collect();
    apps.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
    let mut seen = HashSet::new();
    apps.retain(|app| seen.insert(app.process_name.to_lowercase()));
    apps
}

pub fn list_shortcut_files(root: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    walk(root, root, 0, &mut found);
    found
}

fn walk(root: &Path, dir: &Path, depth: usize, found: &mut Vec<(PathBuf, String)>) {
    if depth > MAX_DEPTH || found.len() >= MAX_SHORTCUTS {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(root, &path, depth + 1, found);
            continue;
        }
        let is_shortcut = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if !is_shortcut {
            continue;
        }
        let folder = dir
            .strip_prefix(root)
            .map(|relative| relative.to_string_lossy().into_owned())
            .unwrap_or_default();
        found.push((path, folder));
    }
}

pub fn collect(roots: &[PathBuf], resolve: &dyn Fn(&Path) -> Option<String>) -> Vec<Shortcut> {
    let mut shortcuts = Vec::new();
    for root in roots {
        for (file, folder) in list_shortcut_files(root) {
            let Some(target) = resolve(&file) else {
                continue;
            };
            let name = file
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("")
                .to_string();
            shortcuts.push(Shortcut { name, folder, target });
        }
    }
    shortcuts
}

pub fn start_menu_roots() -> Vec<PathBuf> {
    ["ProgramData", "APPDATA"]
        .iter()
        .filter_map(|variable| std::env::var_os(variable))
        .map(|dir| PathBuf::from(dir).join("Microsoft").join("Windows").join("Start Menu").join("Programs"))
        .collect()
}

pub fn bgra_to_rgba(pixels: &mut [u8]) {
    for chunk in pixels.chunks_exact_mut(4) {
        chunk.swap(0, 2);
    }
}

pub fn has_alpha(pixels: &[u8]) -> bool {
    pixels.chunks_exact(4).any(|chunk| chunk[3] != 0)
}

pub fn apply_mask(pixels: &mut [u8], mask: &[u8]) {
    for (chunk, mask_chunk) in pixels.chunks_exact_mut(4).zip(mask.chunks_exact(4)) {
        chunk[3] = if mask_chunk[0] == 0 { 255 } else { 0 };
    }
}

pub fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || rgba.len() != (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

pub fn data_url(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png))
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

fn resolve_with_shell(file: &Path) -> Option<String> {
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::System::Com::{CoCreateInstance, IPersistFile, CLSCTX_INPROC_SERVER, STGM_READ};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        let path = wide(file.as_os_str());
        persist.Load(PCWSTR(path.as_ptr()), STGM_READ).ok()?;
        let mut buffer = [0u16; 520];
        link.GetPath(&mut buffer, std::ptr::null_mut(), 0).ok()?;
        let length = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
        let target = String::from_utf16_lossy(&buffer[..length]);
        if target.trim().is_empty() {
            None
        } else {
            Some(target)
        }
    }
}

fn read_icon(exe: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HBITMAP,
    };
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

    unsafe fn bits(bitmap: HBITMAP, width: i32, height: i32) -> Option<Vec<u8>> {
        let hdc = GetDC(None);
        if hdc.is_invalid() {
            return None;
        }
        let mut info = BITMAPINFO::default();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let mut buffer = vec![0u8; (width as usize) * (height as usize) * 4];
        let copied = GetDIBits(hdc, bitmap, 0, height as u32, Some(buffer.as_mut_ptr() as *mut c_void), &mut info, DIB_RGB_COLORS);
        ReleaseDC(None, hdc);
        if copied == 0 {
            None
        } else {
            Some(buffer)
        }
    }

    unsafe {
        let path = wide(std::ffi::OsStr::new(exe));
        let mut file_info = SHFILEINFOW::default();
        let result = SHGetFileInfoW(
            PCWSTR(path.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut file_info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if result == 0 || file_info.hIcon.is_invalid() {
            return None;
        }
        let mut icon_info = ICONINFO::default();
        let got_info = GetIconInfo(file_info.hIcon, &mut icon_info).is_ok();
        let image = if got_info && !icon_info.hbmColor.is_invalid() {
            let mut bitmap = BITMAP::default();
            let filled = GetObjectW(icon_info.hbmColor, std::mem::size_of::<BITMAP>() as i32, Some(&mut bitmap as *mut BITMAP as *mut c_void));
            if filled == 0 || bitmap.bmWidth <= 0 || bitmap.bmHeight <= 0 {
                None
            } else {
                let (width, height) = (bitmap.bmWidth, bitmap.bmHeight);
                bits(icon_info.hbmColor, width, height).map(|mut pixels| {
                    if !has_alpha(&pixels) && !icon_info.hbmMask.is_invalid() {
                        if let Some(mask) = bits(icon_info.hbmMask, width, height) {
                            apply_mask(&mut pixels, &mask);
                        }
                    }
                    bgra_to_rgba(&mut pixels);
                    (width as u32, height as u32, pixels)
                })
            }
        } else {
            None
        };
        if got_info {
            if !icon_info.hbmColor.is_invalid() {
                let _ = DeleteObject(icon_info.hbmColor);
            }
            if !icon_info.hbmMask.is_invalid() {
                let _ = DeleteObject(icon_info.hbmMask);
            }
        }
        let _ = DestroyIcon(file_info.hIcon);
        let (width, height, pixels) = image?;
        encode_png(width, height, &pixels).map(|png| data_url(&png))
    }
}

fn icon_for(exe: &str) -> Option<String> {
    let key = exe.to_lowercase();
    if let Ok(cache) = ICONS.lock() {
        if let Some(found) = cache.get(&key) {
            return found.clone();
        }
    }
    let icon = read_icon(exe);
    if let Ok(mut cache) = ICONS.lock() {
        cache.insert(key, icon.clone());
    }
    icon
}

pub fn names() -> Vec<InstalledApp> {
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};

    let initialised = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok() };
    let shortcuts = collect(&start_menu_roots(), &resolve_with_shell);
    if initialised {
        unsafe { CoUninitialize() };
    }
    pick_apps(shortcuts)
}

pub fn list() -> Vec<InstalledApp> {
    let mut apps = names();
    for app in apps.iter_mut() {
        app.icon = icon_for(&app.path);
    }
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shortcut(name: &str, folder: &str, target: &str) -> Shortcut {
        Shortcut { name: name.to_string(), folder: folder.to_string(), target: target.to_string() }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("eagle-installed-apps-{}-{}", label, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_normal_program_is_kept() {
        assert!(is_user_app(&shortcut("Brave", "", r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe")));
    }

    #[test]
    fn windows_tools_are_dropped() {
        assert!(!is_user_app(&shortcut("Notepad", "", r"C:\Windows\System32\notepad.exe")));
        assert!(!is_user_app(&shortcut("Paint", "", r"C:\WINDOWS\system32\mspaint.exe")));
        assert!(!is_user_app(&shortcut("Calculator", "", r"C:\Program Files\WindowsApps\Calc\calc.exe")));
    }

    #[test]
    fn only_executables_count() {
        assert!(!is_user_app(&shortcut("Docs", "", r"C:\Apps\guide.pdf")));
        assert!(!is_user_app(&shortcut("Folder", "", r"C:\Apps")));
        assert!(!is_user_app(&shortcut("Empty", "", "")));
    }

    #[test]
    fn helper_shortcuts_are_dropped() {
        for name in ["Uninstall Foo", "Foo Readme", "Foo Release Notes", "Foo Website", "Java Runtime", "Foo SDK Tools", "Foo License"] {
            assert!(!is_user_app(&shortcut(name, "", r"C:\Apps\foo.exe")), "{name} should be dropped");
        }
    }

    #[test]
    fn windows_folders_in_the_start_menu_are_dropped() {
        for folder in ["Accessories", "Windows System", "Windows Tools", "Startup", "Windows PowerShell", r"Foo\Administrative Tools"] {
            assert!(!is_user_app(&shortcut("Tool", folder, r"C:\Apps\tool.exe")), "{folder} should be dropped");
        }
        assert!(is_user_app(&shortcut("Tool", "Games", r"C:\Apps\tool.exe")));
    }

    #[test]
    fn eagle_blocker_itself_is_dropped() {
        assert!(!is_user_app(&shortcut("Eagle Blocker", "", r"C:\Program Files\EagleBlocker\EagleBlocker.exe")));
    }

    #[test]
    fn apps_are_sorted_and_deduplicated_by_program() {
        let apps = pick_apps(vec![
            shortcut("zeta", "", r"C:\Apps\zeta.exe"),
            shortcut("Alpha", "", r"C:\Apps\alpha.exe"),
            shortcut("Alpha Copy", "Tools", r"C:\Apps\ALPHA.EXE"),
            shortcut("beta", "", r"C:\Apps\beta.exe"),
        ]);
        let names: Vec<&str> = apps.iter().map(|app| app.display_name.as_str()).collect();
        assert_eq!(names, vec!["Alpha", "beta", "zeta"]);
        assert_eq!(apps[0].process_name, "alpha.exe");
        assert_eq!(apps[0].path, r"C:\Apps\alpha.exe");
    }

    #[test]
    fn the_process_name_is_the_exe_file_name() {
        assert_eq!(exe_name(r"C:\Apps\Deep\Tool.exe"), "Tool.exe");
        assert_eq!(exe_name("  tool.exe  "), "tool.exe");
        assert_eq!(exe_name(""), "");
    }

    #[test]
    fn shortcut_files_are_found_in_nested_folders_with_their_folder() {
        let root = temp_dir("walk");
        std::fs::create_dir_all(root.join("Games").join("Extras")).unwrap();
        std::fs::write(root.join("Top.lnk"), b"").unwrap();
        std::fs::write(root.join("Games").join("Game.LNK"), b"").unwrap();
        std::fs::write(root.join("Games").join("Extras").join("Mod.lnk"), b"").unwrap();
        std::fs::write(root.join("Games").join("notes.txt"), b"").unwrap();
        let mut found: Vec<(String, String)> = list_shortcut_files(&root)
            .into_iter()
            .map(|(path, folder)| (path.file_name().unwrap().to_string_lossy().into_owned(), folder))
            .collect();
        found.sort();
        assert_eq!(
            found,
            vec![
                ("Game.LNK".to_string(), "Games".to_string()),
                ("Mod.lnk".to_string(), "Games\\Extras".to_string()),
                ("Top.lnk".to_string(), String::new()),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_start_menu_gives_nothing() {
        assert!(list_shortcut_files(Path::new(r"C:\definitely\not\here")).is_empty());
    }

    #[test]
    fn collect_names_each_shortcut_and_skips_ones_that_do_not_resolve() {
        let root = temp_dir("collect");
        std::fs::create_dir_all(root.join("Games")).unwrap();
        std::fs::write(root.join("Games").join("Fun.lnk"), b"").unwrap();
        std::fs::write(root.join("Broken.lnk"), b"").unwrap();
        let resolver = |file: &Path| {
            if file.file_stem().unwrap() == "Fun" {
                Some(r"C:\Apps\fun.exe".to_string())
            } else {
                None
            }
        };
        let shortcuts = collect(&[root.clone()], &resolver);
        assert_eq!(shortcuts, vec![shortcut("Fun", "Games", r"C:\Apps\fun.exe")]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn blue_and_red_swap_places() {
        let mut pixels = vec![1, 2, 3, 4, 10, 20, 30, 40];
        bgra_to_rgba(&mut pixels);
        assert_eq!(pixels, vec![3, 2, 1, 4, 30, 20, 10, 40]);
    }

    #[test]
    fn alpha_is_detected_only_when_some_pixel_has_it() {
        assert!(!has_alpha(&[1, 2, 3, 0, 4, 5, 6, 0]));
        assert!(has_alpha(&[1, 2, 3, 0, 4, 5, 6, 255]));
    }

    #[test]
    fn the_mask_makes_black_pixels_solid_and_white_pixels_clear() {
        let mut pixels = vec![9, 9, 9, 0, 8, 8, 8, 0];
        let mask = vec![0, 0, 0, 0, 255, 255, 255, 0];
        apply_mask(&mut pixels, &mask);
        assert_eq!(pixels[3], 255);
        assert_eq!(pixels[7], 0);
    }

    #[test]
    fn pixels_become_a_png_that_decodes_back() {
        let rgba: Vec<u8> = (0..4 * 4 * 4).map(|value| value as u8).collect();
        let bytes = encode_png(4, 4, &rgba).unwrap();
        assert_eq!(&bytes[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut reader = png::Decoder::new(std::io::Cursor::new(bytes)).read_info().unwrap();
        let mut decoded = vec![0u8; reader.output_buffer_size()];
        let frame = reader.next_frame(&mut decoded).unwrap();
        assert_eq!((frame.width, frame.height), (4, 4));
        assert_eq!(&decoded[..frame.buffer_size()], &rgba[..]);
    }

    #[test]
    fn a_png_needs_matching_dimensions_and_pixels() {
        assert!(encode_png(0, 4, &[]).is_none());
        assert!(encode_png(2, 2, &[0u8; 8]).is_none());
    }

    #[test]
    fn the_image_becomes_a_data_url_a_page_can_show() {
        let url = data_url(&[1, 2, 3]);
        assert_eq!(url, "data:image/png;base64,AQID");
    }

    #[test]
    fn apps_serialise_with_the_names_the_pages_use() {
        let app = InstalledApp {
            display_name: "Brave".to_string(),
            process_name: "brave.exe".to_string(),
            path: r"C:\Brave\brave.exe".to_string(),
            icon: Some("data:image/png;base64,AQID".to_string()),
        };
        let value = serde_json::to_value(&app).unwrap();
        assert_eq!(value["displayName"], "Brave");
        assert_eq!(value["processName"], "brave.exe");
        assert_eq!(value.get("path"), None);
        assert_eq!(value["icon"], "data:image/png;base64,AQID");
    }
}
