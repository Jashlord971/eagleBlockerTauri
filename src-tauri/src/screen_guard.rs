use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use tract_onnx::prelude::*;

use crate::picture_finder;

const MODEL_BYTES: &[u8] = include_bytes!("../models/image-safety.onnx");
const SIDE: usize = 224;
const NSFW_INDEX: usize = 1;
const THRESHOLD: f32 = 0.85;
const TILE_ALONE: f32 = 0.95;
const TILES_TOGETHER: usize = 2;
const HITS_NEEDED: u32 = 2;
const CLEARS_NEEDED: u32 = 3;

pub const OVERLAY_CODE: &str = "adult-content";

const NEVER_CLOSED: [&str; 9] = [
    "explorer.exe",
    "applicationframehost.exe",
    "dwm.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "msedgewebview2.exe",
];

static FLAGGED: Mutex<Option<String>> = Mutex::new(None);
static PICTURE: Mutex<Option<String>> = Mutex::new(None);
static TAB_WINDOW: AtomicIsize = AtomicIsize::new(0);
const TAB_BROWSERS: [&str; 7] = ["chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe", "vivaldi.exe", "opera_gx.exe"];
const PICTURE_SIDE: usize = 480;

pub fn flagged() -> bool {
    offender().is_some()
}

pub fn offender() -> Option<String> {
    FLAGGED.lock().ok().and_then(|flagged| flagged.clone())
}

pub fn flag(app: String) {
    if let Ok(mut flagged) = FLAGGED.lock() {
        *flagged = Some(app);
    }
}

pub fn clear() {
    if let Ok(mut flagged) = FLAGGED.lock() {
        *flagged = None;
    }
    if let Ok(mut picture) = PICTURE.lock() {
        *picture = None;
    }
    TAB_WINDOW.store(0, Ordering::SeqCst);
}

pub fn remember_window(window: Option<isize>) {
    TAB_WINDOW.store(window.unwrap_or(0), Ordering::SeqCst);
}

pub fn window() -> Option<isize> {
    match TAB_WINDOW.load(Ordering::SeqCst) {
        0 => None,
        window => Some(window),
    }
}

pub fn supports_tab_close(program: &str) -> bool {
    TAB_BROWSERS.iter().any(|browser| browser.eq_ignore_ascii_case(program.trim()))
}

pub fn remember_picture(frame: &Frame, area: Area) {
    if let Ok(mut picture) = PICTURE.lock() {
        *picture = Some(picture_data_url(frame, area));
    }
}

pub fn picture() -> Option<String> {
    PICTURE.lock().ok().and_then(|picture| picture.clone())
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[(value >> 18) as usize & 63] as char);
        out.push(ALPHABET[(value >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(value >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[value as usize & 63] as char } else { '=' });
    }
    out
}

fn picture_bmp(frame: &Frame, area: Area) -> Vec<u8> {
    let scale = area.width.max(area.height).div_ceil(PICTURE_SIDE).max(1);
    let width = (area.width / scale).max(1);
    let height = (area.height / scale).max(1);
    let padding = (4 - width * 3 % 4) % 4;
    let size = 54 + (width * 3 + padding) * height;
    let mut bmp = Vec::with_capacity(size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(size as u32).to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(width as i32).to_le_bytes());
    bmp.extend_from_slice(&(height as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&[0; 24]);
    for row in (0..height).rev() {
        let y = area.y + row * scale;
        for column in 0..width {
            let at = (y * frame.width + area.x + column * scale) * 4;
            bmp.extend_from_slice(&frame.bgra[at..at + 3]);
        }
        bmp.resize(bmp.len() + padding, 0);
    }
    bmp
}

pub fn picture_data_url(frame: &Frame, area: Area) -> String {
    format!("data:image/bmp;base64,{}", base64(&picture_bmp(frame, area)))
}

pub fn closable_app(found: Option<String>, own_exe: &str) -> String {
    found
        .map(|name| name.to_lowercase())
        .filter(|name| !name.eq_ignore_ascii_case(own_exe) && !NEVER_CLOSED.contains(&name.as_str()))
        .unwrap_or_default()
}

pub fn most_common(names: &[String]) -> Option<String> {
    names
        .iter()
        .max_by_key(|name| names.iter().filter(|other| other == name).count())
        .cloned()
}

#[derive(Clone)]
pub struct Frame {
    pub left: i32,
    pub top: i32,
    pub width: usize,
    pub height: usize,
    pub bgra: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Area {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

pub fn whole_screen(frame: &Frame) -> Area {
    Area { x: 0, y: 0, width: frame.width, height: frame.height }
}

pub fn model_input(frame: &Frame, area: Area) -> Vec<f32> {
    let mut input = vec![0.0f32; 3 * SIDE * SIDE];
    for row in 0..SIDE {
        let top = area.y + row * area.height / SIDE;
        let bottom = (area.y + (row + 1) * area.height / SIDE).max(top + 1);
        for column in 0..SIDE {
            let left = area.x + column * area.width / SIDE;
            let right = (area.x + (column + 1) * area.width / SIDE).max(left + 1);
            let mut sum = [0u32; 3];
            for y in top..bottom {
                for pixel in frame.bgra[(y * frame.width + left) * 4..(y * frame.width + right) * 4].chunks_exact(4) {
                    sum[0] += u32::from(pixel[2]);
                    sum[1] += u32::from(pixel[1]);
                    sum[2] += u32::from(pixel[0]);
                }
            }
            let count = ((bottom - top) * (right - left)) as f32;
            for channel in 0..3 {
                input[channel * SIDE * SIDE + row * SIDE + column] = sum[channel] as f32 / count;
            }
        }
    }
    input
}

pub trait Judge {
    fn adult_score(&mut self, frame: &Frame, area: Area) -> Result<f32, String>;
}

pub struct ModelJudge {
    model: Arc<TypedRunnableModel>,
}

impl ModelJudge {
    pub fn load() -> Result<Self, String> {
        let model = tract_onnx::onnx()
            .with_ignore_output_shapes(true)
            .with_ignore_value_info(true)
            .model_for_read(&mut std::io::Cursor::new(MODEL_BYTES))
            .and_then(|model| model.with_input_fact(0, f32::fact([1, 3, SIDE, SIDE]).into()))
            .and_then(|model| model.into_optimized())
            .and_then(|model| model.into_runnable())
            .map_err(|e| format!("{e:#}"))?;
        Ok(Self { model })
    }
}

impl Judge for ModelJudge {
    fn adult_score(&mut self, frame: &Frame, area: Area) -> Result<f32, String> {
        let input = Tensor::from_shape(&[1, 3, SIDE, SIDE], &model_input(frame, area)).map_err(|e| e.to_string())?;
        let outputs = self.model.run(tvec!(input.into())).map_err(|e| e.to_string())?;
        let scores = outputs[0].to_plain_array_view::<f32>().map_err(|e| e.to_string())?;
        scores.iter().nth(NSFW_INDEX).copied().ok_or_else(|| "the model gave no score".to_string())
    }
}

fn fingerprint(frames: &[Frame]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for frame in frames {
        (frame.width, frame.height).hash(&mut hasher);
        frame.bgra.hash(&mut hasher);
    }
    hasher.finish()
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hit {
    pub monitor: usize,
    pub area: Area,
}

pub fn debug_note(message: String) {
    if cfg!(debug_assertions) {
        eprintln!("screen guard: {message}");
    }
}

pub fn mean_brightness(frame: &Frame) -> f32 {
    let samples: Vec<&[u8]> = frame.bgra.chunks_exact(4).step_by(32).collect();
    if samples.is_empty() {
        return 0.0;
    }
    let total: f32 = samples.iter().map(|pixel| f32::from(pixel[0]) + f32::from(pixel[1]) + f32::from(pixel[2])).sum();
    total / (samples.len() * 3) as f32
}

#[derive(Default)]
pub struct ScoreCache {
    scores: HashMap<usize, (u64, f32)>,
    pictures: Remembered,
}

const REMEMBERED: usize = 64;

#[derive(Default)]
struct Remembered {
    scores: HashMap<u64, f32>,
    oldest_first: VecDeque<u64>,
}

impl Remembered {
    fn get(&mut self, stamp: u64) -> Option<f32> {
        let score = self.scores.get(&stamp).copied()?;
        self.keep(stamp, score);
        Some(score)
    }

    fn keep(&mut self, stamp: u64, score: f32) {
        if self.scores.insert(stamp, score).is_some() {
            self.oldest_first.retain(|&other| other != stamp);
        }
        self.oldest_first.push_back(stamp);
        if self.oldest_first.len() > REMEMBERED {
            if let Some(forgotten) = self.oldest_first.pop_front() {
                self.scores.remove(&forgotten);
            }
        }
    }
}

impl ScoreCache {
    pub fn new() -> Self {
        Self::default()
    }
}

fn area_fingerprint(frame: &Frame, area: Area) -> u64 {
    let mut hasher = DefaultHasher::new();
    (frame.width, frame.height, area.x, area.y).hash(&mut hasher);
    content_fingerprint(frame, area).hash(&mut hasher);
    hasher.finish()
}

fn content_fingerprint(frame: &Frame, area: Area) -> u64 {
    let mut hasher = DefaultHasher::new();
    (area.width, area.height).hash(&mut hasher);
    for y in area.y..area.y + area.height {
        let start = (y * frame.width + area.x) * 4;
        frame.bgra[start..start + area.width * 4].hash(&mut hasher);
    }
    hasher.finish()
}

fn find_adult_content(judge: &mut dyn Judge, frames: &[Frame], cache: &mut ScoreCache) -> Result<Option<Hit>, String> {
    if frames.is_empty() {
        debug_note("no frame was captured".to_string());
    }
    for (monitor, frame) in frames.iter().enumerate() {
        if frame.width == 0 || frame.height == 0 {
            continue;
        }
        let area = whole_screen(frame);
        let stamp = area_fingerprint(frame, area);
        let before = cache.scores.get(&monitor).copied();
        let score = match before {
            Some((seen, score)) if seen == stamp => score,
            _ => judge.adult_score(frame, area)?,
        };
        cache.scores.insert(monitor, (stamp, score));
        let change = match before {
            Some((_, last)) => format!("{:+.3}", score - last),
            None => "first look".to_string(),
        };
        debug_note(format!(
            "monitor {monitor} {}x{} brightness {:.0}, score {score:.3} ({change} since the last look, flags at {THRESHOLD})",
            frame.width,
            frame.height,
            mean_brightness(frame)
        ));
        if score >= THRESHOLD {
            return Ok(Some(Hit { monitor, area }));
        }
        if let Some(area) = find_adult_picture(judge, monitor, frame, cache)? {
            return Ok(Some(Hit { monitor, area }));
        }
    }
    Ok(None)
}

fn find_adult_picture(
    judge: &mut dyn Judge,
    monitor: usize,
    frame: &Frame,
    cache: &mut ScoreCache,
) -> Result<Option<Area>, String> {
    let started = std::time::Instant::now();
    let pictures = picture_finder::pictures(frame);
    let mut suspects = Vec::new();
    let mut highest = 0.0f32;
    let mut scored = 0;
    let mut found = None;
    for &area in &pictures {
        let stamp = content_fingerprint(frame, area);
        let score = match cache.pictures.get(stamp) {
            Some(score) => score,
            None => {
                scored += 1;
                let score = judge.adult_score(frame, area)?;
                cache.pictures.keep(stamp, score);
                score
            }
        };
        highest = highest.max(score);
        if score >= THRESHOLD {
            suspects.push((score, area));
        }
        if score >= TILE_ALONE || suspects.len() >= TILES_TOGETHER {
            found = suspects.iter().max_by(|a, b| a.0.total_cmp(&b.0)).map(|&(_, area)| area);
            break;
        }
    }
    debug_note(format!(
        "monitor {monitor} found {} pictures, scored {scored} anew, highest {highest:.3}, took {} ms",
        pictures.len(),
        started.elapsed().as_millis()
    ));
    Ok(found)
}

#[derive(Default)]
pub struct Watcher {
    hits: u32,
    clears: u32,
    clean: Option<u64>,
    cache: ScoreCache,
}

impl Watcher {
    pub fn check(&mut self, judge: &mut dyn Judge, frames: &[Frame]) -> Result<Option<Hit>, String> {
        let seen = fingerprint(frames);
        if self.clean == Some(seen) {
            debug_note("the screen has not changed since the last clean look".to_string());
            return Ok(None);
        }
        let found = find_adult_content(judge, frames, &mut self.cache)?;
        if found.is_some() {
            self.hits += 1;
            debug_note(format!("flagged look {} of {HITS_NEEDED}", self.hits));
            self.clean = None;
        } else {
            self.hits = 0;
            self.clean = Some(seen);
        }
        Ok(found.filter(|_| self.hits >= HITS_NEEDED))
    }

    pub fn gone(&mut self, judge: &mut dyn Judge, frames: &[Frame]) -> Result<bool, String> {
        if frames.is_empty() || find_adult_content(judge, frames, &mut self.cache)?.is_some() {
            self.clears = 0;
            return Ok(false);
        }
        self.clears += 1;
        Ok(self.clears >= CLEARS_NEEDED)
    }

    pub fn suspects(&self) -> bool {
        self.hits > 0
    }
}

#[cfg(windows)]
pub mod desktop {
    use super::{most_common, Area, Frame};
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM, POINT, RECT};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetAncestor, GetForegroundWindow, GetWindowDisplayAffinity, GetWindowRect, GetWindowThreadProcessId,
        SetForegroundWindow, SetWindowDisplayAffinity, WindowFromPoint, GA_ROOT, WDA_EXCLUDEFROMCAPTURE,
    };
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HDC,
        HMONITOR, SRCCOPY,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, VIRTUAL_KEY,
        VK_CONTROL, VK_LWIN, VK_M, VK_W,
    };

    unsafe extern "system" fn collect(_: HMONITOR, _: HDC, rect: *mut RECT, found: LPARAM) -> BOOL {
        let found = &mut *(found.0 as *mut Vec<RECT>);
        found.push(*rect);
        true.into()
    }

    fn monitors() -> Vec<RECT> {
        let mut found: Vec<RECT> = Vec::new();
        unsafe {
            let _ = EnumDisplayMonitors(HDC::default(), None, Some(collect), LPARAM(&mut found as *mut _ as isize));
        }
        found
    }

    fn capture(area: RECT, mut bgra: Vec<u8>) -> Result<Frame, String> {
        let width = area.right - area.left;
        let height = area.bottom - area.top;
        if width <= 0 || height <= 0 {
            return Err("empty monitor".to_string());
        }
        let size = width as usize * height as usize * 4;
        if bgra.len() != size {
            bgra.resize(size, 0);
        }
        let copied = unsafe {
            let screen = GetDC(None);
            let memory = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, width, height);
            let previous = SelectObject(memory, bitmap);
            let drawn = BitBlt(memory, 0, 0, width, height, screen, area.left, area.top, SRCCOPY | CAPTUREBLT);
            SelectObject(memory, previous);
            let mut info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let lines = GetDIBits(
                memory,
                bitmap,
                0,
                height as u32,
                Some(bgra.as_mut_ptr().cast()),
                &mut info,
                DIB_RGB_COLORS,
            );
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(memory);
            ReleaseDC(None, screen);
            drawn.is_ok() && lines == height
        };
        if !copied {
            return Err("the screen could not be captured".to_string());
        }
        for pixel in bgra.chunks_exact_mut(4) {
            pixel[3] = 255;
        }
        Ok(Frame { left: area.left, top: area.top, width: width as usize, height: height as usize, bgra })
    }

    fn program_of(window: HWND) -> Option<String> {
        let mut id = 0u32;
        let mut path = [0u16; 1024];
        let mut length = path.len() as u32;
        unsafe {
            GetWindowThreadProcessId(window, Some(&mut id));
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id).ok()?;
            let named = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(path.as_mut_ptr()), &mut length);
            let _ = CloseHandle(process);
            named.ok()?;
        }
        let path = String::from_utf16_lossy(&path[..length as usize]);
        path.rsplit('\\').next().map(str::to_string)
    }

    fn active_window_on(frame: &Frame) -> Option<HWND> {
        let mut rect = RECT::default();
        let window = unsafe { GetForegroundWindow() };
        unsafe { GetWindowRect(window, &mut rect) }.ok()?;
        let x = (rect.left + rect.right) / 2 - frame.left;
        let y = (rect.top + rect.bottom) / 2 - frame.top;
        let on_monitor = (0..frame.width as i32).contains(&x) && (0..frame.height as i32).contains(&y);
        on_monitor.then_some(window)
    }

    fn active_program_on(frame: &Frame) -> Option<String> {
        active_window_on(frame).and_then(program_of)
    }

    pub fn window_showing(frame: &Frame, area: Area) -> Option<isize> {
        if area.width == frame.width && area.height == frame.height {
            if let Some(active) = active_window_on(frame) {
                return Some(active.0 as isize);
            }
        }
        let mut handles = Vec::new();
        for row in 1..6 {
            for column in 1..6 {
                let point = POINT {
                    x: frame.left + (area.x + area.width * column / 6) as i32,
                    y: frame.top + (area.y + area.height * row / 6) as i32,
                };
                let window = unsafe { GetAncestor(WindowFromPoint(point), GA_ROOT) };
                if !window.0.is_null() {
                    handles.push((window.0 as isize).to_string());
                }
            }
        }
        most_common(&handles)?.parse().ok()
    }

    pub fn close_tab_in(window: isize) -> bool {
        let window = HWND(window as *mut _);
        if !unsafe { SetForegroundWindow(window) }.as_bool() {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
        if unsafe { GetForegroundWindow() } != window {
            return false;
        }
        let presses = [
            key(VK_CONTROL, KEYBD_EVENT_FLAGS(0)),
            key(VK_W, KEYBD_EVENT_FLAGS(0)),
            key(VK_W, KEYEVENTF_KEYUP),
            key(VK_CONTROL, KEYEVENTF_KEYUP),
        ];
        unsafe {
            SendInput(&presses, std::mem::size_of::<INPUT>() as i32);
        }
        true
    }

    pub fn program_showing(frame: &Frame, area: Area) -> Option<String> {
        if area.width == frame.width && area.height == frame.height {
            if let Some(active) = active_program_on(frame) {
                return Some(active);
            }
        }
        let mut names = Vec::new();
        for row in 1..6 {
            for column in 1..6 {
                let point = POINT {
                    x: frame.left + (area.x + area.width * column / 6) as i32,
                    y: frame.top + (area.y + area.height * row / 6) as i32,
                };
                let window = unsafe { GetAncestor(WindowFromPoint(point), GA_ROOT) };
                names.extend(program_of(window));
            }
        }
        most_common(&names)
    }

    pub fn hide_from_capture(window: isize) -> bool {
        let window = HWND(window as *mut _);
        let mut affinity = 0u32;
        unsafe {
            SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE).is_ok()
                && GetWindowDisplayAffinity(window, &mut affinity).is_ok()
                && affinity == WDA_EXCLUDEFROMCAPTURE.0
        }
    }

    pub fn refresh(frames: &mut Vec<Frame>) {
        let mut next = Vec::new();
        for (position, area) in monitors().into_iter().enumerate() {
            let recycled = frames.get_mut(position).map(|frame| std::mem::take(&mut frame.bgra)).unwrap_or_default();
            if let Ok(frame) = capture(area, recycled) {
                next.push(frame);
            }
        }
        *frames = next;
    }

    fn key(code: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: code, dwFlags: flags, ..Default::default() } },
        }
    }

    pub fn minimize_all_windows() {
        let presses = [
            key(VK_LWIN, KEYBD_EVENT_FLAGS(0)),
            key(VK_M, KEYBD_EVENT_FLAGS(0)),
            key(VK_M, KEYEVENTF_KEYUP),
            key(VK_LWIN, KEYEVENTF_KEYUP),
        ];
        unsafe {
            SendInput(&presses, std::mem::size_of::<INPUT>() as i32);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeJudge {
        score: f32,
        calls: usize,
    }

    impl Judge for FakeJudge {
        fn adult_score(&mut self, _: &Frame, _: Area) -> Result<f32, String> {
            self.calls += 1;
            Ok(self.score)
        }
    }

    fn frame(width: usize, height: usize, shade: u8) -> Frame {
        Frame { left: 0, top: 0, width, height, bgra: vec![shade; width * height * 4] }
    }

    #[test]
    fn only_browsers_get_a_tab_closed_and_the_name_is_matched_loosely() {
        for program in ["chrome.exe", "Brave.EXE", " msedge.exe ", "firefox.exe", "vivaldi.exe"] {
            assert!(supports_tab_close(program), "{program}");
        }
        for program in ["", "winword.exe", "explorer.exe", "notepad.exe", "brave", "mybrave.exe"] {
            assert!(!supports_tab_close(program), "{program}");
        }
    }

    #[test]
    fn an_unchanged_screen_reuses_the_cached_score() {
        let screen = frame(100, 100, 7);
        let mut cache = ScoreCache::new();
        let mut judge = FakeJudge { score: 0.3, calls: 0 };
        find_adult_content(&mut judge, &[screen.clone()], &mut cache).unwrap();
        assert_eq!(judge.calls, 1);
        find_adult_content(&mut judge, &[screen], &mut cache).unwrap();
        assert_eq!(judge.calls, 1);
    }

    #[test]
    fn only_the_monitor_that_changed_is_scored_again() {
        let first = frame(100, 100, 7);
        let mut second = frame(100, 100, 9);
        let mut cache = ScoreCache::new();
        let mut judge = FakeJudge { score: 0.3, calls: 0 };
        find_adult_content(&mut judge, &[first.clone(), second.clone()], &mut cache).unwrap();
        assert_eq!(judge.calls, 2);
        second.bgra[(99 * 100 + 99) * 4] = 200;
        find_adult_content(&mut judge, &[first, second], &mut cache).unwrap();
        assert_eq!(judge.calls, 3);
    }

    #[test]
    fn a_cached_score_gives_the_same_verdict_as_scoring_again() {
        let screen = frame(100, 100, 1);
        let mut cache = ScoreCache::new();
        let mut judge = FakeJudge { score: 0.95, calls: 0 };
        let fresh = find_adult_content(&mut judge, &[screen.clone()], &mut cache).unwrap();
        let cached = find_adult_content(&mut judge, &[screen], &mut cache).unwrap();
        assert_eq!(fresh, cached);
        assert!(cached.is_some());
    }

    #[test]
    fn the_previous_best_score_is_remembered_for_each_monitor() {
        let mut cache = ScoreCache::new();
        let mut judge = FakeJudge { score: 0.3, calls: 0 };
        find_adult_content(&mut judge, &[frame(100, 100, 7), frame(100, 100, 9)], &mut cache).unwrap();
        let last = |cache: &ScoreCache, monitor| cache.scores.get(&monitor).map(|(_, score)| *score);
        assert_eq!(last(&cache, 0), Some(0.3));
        assert_eq!(last(&cache, 1), Some(0.3));
        judge.score = 0.5;
        find_adult_content(&mut judge, &[frame(100, 100, 8)], &mut cache).unwrap();
        assert_eq!(last(&cache, 0), Some(0.5));
        assert_eq!(last(&cache, 1), Some(0.3));
    }

    #[test]
    fn a_different_screen_size_never_reuses_a_score() {
        let mut cache = ScoreCache::new();
        let mut judge = FakeJudge { score: 0.3, calls: 0 };
        find_adult_content(&mut judge, &[frame(100, 100, 7)], &mut cache).unwrap();
        let before = judge.calls;
        find_adult_content(&mut judge, &[frame(120, 100, 7)], &mut cache).unwrap();
        assert_eq!(judge.calls - before, 1);
    }

    #[test]
    fn base64_matches_the_standard_examples() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Many hands"), "TWFueSBoYW5kcw==");
    }

    #[test]
    fn the_flagged_picture_is_held_in_every_build_until_cleared() {
        let source = include_str!("screen_guard.rs");
        let remember = &source[source.find("pub fn remember_picture").unwrap()..source.find("pub fn picture()").unwrap()];
        assert!(!remember.contains("debug_assertions"));

        remember_picture(&frame(2, 2, 90), Area { x: 0, y: 0, width: 2, height: 2 });
        assert!(picture().unwrap().starts_with("data:image/bmp;base64,"));
        clear();
        assert_eq!(picture(), None);
    }

    #[test]
    fn the_picture_is_a_bottom_up_bgr_bitmap_padded_to_four_bytes() {
        let one = Frame { left: 0, top: 0, width: 1, height: 1, bgra: vec![30, 20, 10, 255] };
        let bmp = picture_bmp(&one, Area { x: 0, y: 0, width: 1, height: 1 });
        assert_eq!(&bmp[0..2], b"BM");
        assert_eq!(bmp.len(), 58);
        assert_eq!(&bmp[54..58], &[30, 20, 10, 0]);
        assert_eq!(u32::from_le_bytes(bmp[2..6].try_into().unwrap()) as usize, bmp.len());
    }

    #[test]
    fn a_large_area_is_shrunk_to_fit_and_a_small_one_is_kept() {
        let big = frame(1920, 1080, 90);
        let shrunk = picture_bmp(&big, Area { x: 0, y: 0, width: 1920, height: 1080 });
        assert_eq!(i32::from_le_bytes(shrunk[18..22].try_into().unwrap()), 480);
        assert_eq!(i32::from_le_bytes(shrunk[22..26].try_into().unwrap()), 270);
        let small = frame(100, 50, 90);
        let kept = picture_bmp(&small, Area { x: 0, y: 0, width: 100, height: 50 });
        assert_eq!(i32::from_le_bytes(kept[18..22].try_into().unwrap()), 100);
        assert_eq!(i32::from_le_bytes(kept[22..26].try_into().unwrap()), 50);
        assert_eq!(kept.len(), 54 + 300 * 50);
    }

    #[test]
    fn only_the_flagged_area_is_cropped_into_the_picture() {
        let mut screen = frame(4, 4, 0);
        let at = (2 * 4 + 1) * 4;
        screen.bgra[at..at + 4].copy_from_slice(&[50, 100, 200, 255]);
        let bmp = picture_bmp(&screen, Area { x: 1, y: 2, width: 1, height: 1 });
        assert_eq!(&bmp[54..58], &[50, 100, 200, 0]);
        assert!(picture_data_url(&screen, Area { x: 1, y: 2, width: 1, height: 1 }).starts_with("data:image/bmp;base64,Qk"));
    }

    #[test]
    fn brightness_is_the_average_shade_and_a_black_frame_is_zero() {
        assert_eq!(mean_brightness(&frame(40, 40, 0)), 0.0);
        assert_eq!(mean_brightness(&frame(40, 40, 200)), 200.0);
        assert_eq!(mean_brightness(&Frame { left: 0, top: 0, width: 0, height: 0, bgra: Vec::new() }), 0.0);
    }

    #[test]
    fn a_flag_names_the_whole_screen_it_was_found_on() {
        let mut judge = FakeJudge { score: 0.95, calls: 0 };
        let found = find_adult_content(&mut judge, &[frame(100, 80, 1)], &mut ScoreCache::new()).unwrap().unwrap();
        assert_eq!(found, Hit { monitor: 0, area: Area { x: 0, y: 0, width: 100, height: 80 } });
    }

    #[test]
    fn windows_parts_and_the_app_itself_are_never_closed() {
        let own = "eagleblocker.exe";
        assert_eq!(closable_app(Some("Chrome.exe".into()), own), "chrome.exe");
        assert_eq!(closable_app(Some("Explorer.EXE".into()), own), "");
        assert_eq!(closable_app(Some("EagleBlocker.exe".into()), own), "");
        assert_eq!(closable_app(None, own), "");
    }

    #[test]
    fn the_program_under_most_points_is_chosen() {
        let names: Vec<String> = ["a.exe", "b.exe", "b.exe"].map(String::from).to_vec();
        assert_eq!(most_common(&names), Some("b.exe".to_string()));
        assert_eq!(most_common(&[]), None);
    }

    struct PictureJudge {
        scores: Vec<f32>,
        calls: usize,
    }

    impl Judge for PictureJudge {
        fn adult_score(&mut self, frame: &Frame, area: Area) -> Result<f32, String> {
            self.calls += 1;
            if area == whole_screen(frame) {
                return Ok(0.1);
            }
            Ok(self.scores[area.x / 160])
        }
    }

    fn folder(pictures: usize) -> Frame {
        let mut screen = frame(640, 240, 32);
        for picture in 0..pictures {
            for y in 40..136 {
                for x in picture * 160 + 40..picture * 160 + 136 {
                    let mixed = (x as u32).wrapping_mul(73_856_093) ^ (y as u32).wrapping_mul(19_349_663);
                    let colour = mixed.wrapping_mul(2_654_435_761) >> 4;
                    screen.bgra[(y * 640 + x) * 4..(y * 640 + x) * 4 + 4].copy_from_slice(&colour.to_le_bytes());
                }
            }
        }
        screen
    }

    fn look(scores: &[f32]) -> Option<Hit> {
        let mut judge = PictureJudge { scores: scores.to_vec(), calls: 0 };
        find_adult_content(&mut judge, &[folder(scores.len())], &mut ScoreCache::new()).unwrap()
    }

    #[test]
    fn one_small_picture_is_flagged_only_when_the_model_is_very_sure() {
        assert_eq!(look(&[0.1, 0.94, 0.1]), None);
        let hit = look(&[0.1, 0.96, 0.1]).unwrap();
        assert_eq!(hit, Hit { monitor: 0, area: Area { x: 200, y: 40, width: 96, height: 96 } });
    }

    #[test]
    fn two_likely_pictures_are_flagged_and_the_surer_one_is_named() {
        let hit = look(&[0.86, 0.1, 0.9]).unwrap();
        assert_eq!(hit.area, Area { x: 360, y: 40, width: 96, height: 96 });
        assert_eq!(look(&[0.86, 0.84, 0.1]), None);
    }

    #[test]
    fn unchanged_pictures_are_not_scored_again() {
        let mut judge = PictureJudge { scores: vec![0.1; 4], calls: 0 };
        let mut cache = ScoreCache::new();
        let mut screen = folder(3);
        find_adult_content(&mut judge, &[screen.clone()], &mut cache).unwrap();
        assert_eq!(judge.calls, 4);
        screen.bgra[0] = 200;
        find_adult_content(&mut judge, &[screen], &mut cache).unwrap();
        assert_eq!(judge.calls, 5);
        find_adult_content(&mut judge, &[folder(4)], &mut cache).unwrap();
        assert_eq!(judge.calls, 7);
    }

    fn scrolled(screen: &Frame, lines: usize) -> Frame {
        let mut moved = frame(screen.width, screen.height, 32);
        let skipped = lines * screen.width * 4;
        let kept = moved.bgra.len() - skipped;
        moved.bgra[..kept].copy_from_slice(&screen.bgra[skipped..]);
        moved
    }

    #[test]
    fn a_picture_that_only_moved_is_not_scored_again() {
        let mut judge = PictureJudge { scores: vec![0.1; 4], calls: 0 };
        let mut cache = ScoreCache::new();
        let screen = folder(3);
        find_adult_content(&mut judge, &[screen.clone()], &mut cache).unwrap();
        assert_eq!(judge.calls, 4);
        for (looks, lines) in [3, 11, 24].into_iter().enumerate() {
            find_adult_content(&mut judge, &[scrolled(&screen, lines)], &mut cache).unwrap();
            assert_eq!(judge.calls, 5 + looks, "scrolled by {lines}");
        }
    }

    #[test]
    fn the_oldest_score_is_forgotten_once_the_memory_is_full() {
        let mut remembered = Remembered::default();
        for stamp in 0..REMEMBERED as u64 {
            remembered.keep(stamp, 0.5);
        }
        assert_eq!(remembered.get(0), Some(0.5));
        remembered.keep(1000, 0.9);
        assert_eq!(remembered.get(1), None);
        assert_eq!(remembered.get(0), Some(0.5));
        assert_eq!(remembered.get(1000), Some(0.9));
        assert_eq!(remembered.scores.len(), REMEMBERED);
        assert_eq!(remembered.oldest_first.len(), REMEMBERED);
    }

    #[test]
    fn a_warning_stays_up_while_a_small_picture_is_still_showing() {
        let mut judge = PictureJudge { scores: vec![0.99], calls: 0 };
        let mut watcher = Watcher::default();
        for _ in 0..5 {
            assert_eq!(watcher.gone(&mut judge, &[folder(1)]), Ok(false));
        }
    }

    #[test]
    fn a_screen_with_no_pictures_is_scored_once_as_a_whole() {
        let mut judge = FakeJudge { score: 0.1, calls: 0 };
        find_adult_content(&mut judge, &[frame(1920, 1080, 5)], &mut ScoreCache::new()).unwrap();
        assert_eq!(judge.calls, 1);
        assert_eq!(whole_screen(&frame(1920, 1080, 5)), Area { x: 0, y: 0, width: 1920, height: 1080 });
        find_adult_content(&mut judge, &[frame(0, 1080, 5)], &mut ScoreCache::new()).unwrap();
        assert_eq!(judge.calls, 1);
    }

    #[test]
    fn shrinking_averages_the_pixels_and_keeps_channels_apart() {
        let mut picture = frame(448, 448, 0);
        for pixel in picture.bgra.chunks_exact_mut(4) {
            pixel[2] = 200;
            pixel[0] = 40;
        }
        let input = model_input(&picture, Area { x: 0, y: 0, width: 448, height: 448 });
        assert_eq!(input[0], 200.0);
        assert_eq!(input[SIDE * SIDE], 0.0);
        assert_eq!(input[2 * SIDE * SIDE], 40.0);
    }

    #[test]
    fn a_picture_smaller_than_the_model_input_is_stretched() {
        let input = model_input(&frame(10, 10, 9), Area { x: 0, y: 0, width: 10, height: 10 });
        assert!(input.iter().all(|value| *value == 9.0));
    }

    #[test]
    fn content_is_flagged_only_after_it_is_seen_twice() {
        let mut judge = FakeJudge { score: 0.95, calls: 0 };
        let mut watcher = Watcher::default();
        let screen = [frame(100, 100, 1)];
        assert_eq!(watcher.check(&mut judge, &screen), Ok(None));
        assert!(watcher.suspects());
        assert!(watcher.check(&mut judge, &screen).unwrap().is_some());
    }

    #[test]
    fn an_unchanged_clean_screen_is_not_scored_again() {
        let mut judge = FakeJudge { score: 0.1, calls: 0 };
        let mut watcher = Watcher::default();
        let screen = [frame(100, 100, 1)];
        assert_eq!(watcher.check(&mut judge, &screen), Ok(None));
        let after_first = judge.calls;
        assert_eq!(watcher.check(&mut judge, &screen), Ok(None));
        assert_eq!(judge.calls, after_first);
        assert_eq!(watcher.check(&mut judge, &[frame(100, 100, 2)]), Ok(None));
        assert!(judge.calls > after_first);
    }

    #[test]
    fn a_flag_is_dropped_only_after_three_clean_looks_in_a_row() {
        let mut judge = FakeJudge { score: 0.1, calls: 0 };
        let mut watcher = Watcher::default();
        let screen = [frame(100, 100, 1)];
        let changed = [frame(100, 100, 2)];
        let later = [frame(100, 100, 3)];
        assert_eq!(watcher.gone(&mut judge, &screen), Ok(false));
        assert_eq!(watcher.gone(&mut judge, &screen), Ok(false));
        judge.score = 0.99;
        assert_eq!(watcher.gone(&mut judge, &changed), Ok(false));
        judge.score = 0.1;
        assert_eq!(watcher.gone(&mut judge, &later), Ok(false));
        assert_eq!(watcher.gone(&mut judge, &later), Ok(false));
        assert_eq!(watcher.gone(&mut judge, &later), Ok(true));
    }

    #[test]
    fn a_screen_that_cannot_be_captured_is_not_counted_as_clean() {
        let mut judge = FakeJudge { score: 0.1, calls: 0 };
        let mut watcher = Watcher::default();
        for _ in 0..5 {
            assert_eq!(watcher.gone(&mut judge, &[]), Ok(false));
        }
    }

    #[test]
    fn the_bundled_model_loads_and_passes_a_blank_screen() {
        let mut judge = ModelJudge::load().unwrap();
        let blank = frame(320, 240, 255);
        let score = judge.adult_score(&blank, whole_screen(&blank)).unwrap();
        assert!((0.0..THRESHOLD).contains(&score), "score was {score}");
    }

    #[test]
    fn the_bundled_model_gives_a_usable_score_on_flat_screens() {
        let mut judge = ModelJudge::load().unwrap();
        for shade in [0u8, 64, 128, 192, 255] {
            let screen = frame(320, 240, shade);
            let score = judge.adult_score(&screen, whole_screen(&screen)).unwrap();
            assert!(score.is_finite() && (0.0..=1.0).contains(&score), "shade {shade} gave {score}");
        }
    }
}
