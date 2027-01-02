use crate::screen_guard::{Area, Frame};

const BLOCK: usize = 8;
const SHADES_NEEDED: usize = 6;
const MIN_SIDE: usize = 64;
const MIN_FILL_PERCENT: usize = 60;
const FLAT_SPREAD: u8 = 12;
const MIN_GAP: usize = 2;
pub const MAX_FOUND: usize = 8;

fn is_busy(frame: &Frame, left: usize, top: usize) -> bool {
    let mut shades = [0u16; SHADES_NEEDED];
    let mut count = 0;
    for y in top..top + BLOCK {
        let start = (y * frame.width + left) * 4;
        for pixel in frame.bgra[start..start + BLOCK * 4].chunks_exact(4) {
            let shade = u16::from(pixel[0] >> 4) << 8 | u16::from(pixel[1] >> 4) << 4 | u16::from(pixel[2] >> 4);
            if !shades[..count].contains(&shade) {
                shades[count] = shade;
                count += 1;
                if count == SHADES_NEEDED {
                    return true;
                }
            }
        }
    }
    false
}

struct Blocks {
    columns: usize,
    rows: usize,
    busy: Vec<bool>,
}

impl Blocks {
    fn of(frame: &Frame) -> Self {
        let columns = frame.width / BLOCK;
        let rows = frame.height / BLOCK;
        let busy = (0..rows * columns)
            .map(|at| is_busy(frame, at % columns * BLOCK, at / columns * BLOCK))
            .collect();
        Self { columns, rows, busy }
    }

    fn regions(&self) -> Vec<Area> {
        let mut seen = vec![false; self.busy.len()];
        let mut found = Vec::new();
        for first in 0..self.busy.len() {
            if !self.busy[first] || seen[first] {
                continue;
            }
            seen[first] = true;
            let mut waiting = vec![first];
            let (mut left, mut right) = (self.columns, 0);
            let (mut top, mut bottom) = (self.rows, 0);
            while let Some(at) = waiting.pop() {
                let (column, row) = (at % self.columns, at / self.columns);
                left = left.min(column);
                right = right.max(column + 1);
                top = top.min(row);
                bottom = bottom.max(row + 1);
                for next_row in row.saturating_sub(1)..(row + 2).min(self.rows) {
                    for next_column in column.saturating_sub(1)..(column + 2).min(self.columns) {
                        let next = next_row * self.columns + next_column;
                        if self.busy[next] && !seen[next] {
                            seen[next] = true;
                            waiting.push(next);
                        }
                    }
                }
            }
            found.push(Area {
                x: left * BLOCK,
                y: top * BLOCK,
                width: (right - left) * BLOCK,
                height: (bottom - top) * BLOCK,
            });
        }
        found
    }

    fn mostly_filled(&self, area: Area) -> bool {
        let mut busy = 0;
        for row in area.y / BLOCK..(area.y + area.height) / BLOCK {
            for column in area.x / BLOCK..(area.x + area.width) / BLOCK {
                busy += usize::from(self.busy[row * self.columns + column]);
            }
        }
        busy * 100 >= (area.width / BLOCK) * (area.height / BLOCK) * MIN_FILL_PERCENT
    }
}

fn overlap(a: Area, b: Area) -> bool {
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
}

fn around(a: Area, b: Area) -> Area {
    let x = a.x.min(b.x);
    let y = a.y.min(b.y);
    Area {
        x,
        y,
        width: (a.x + a.width).max(b.x + b.width) - x,
        height: (a.y + a.height).max(b.y + b.height) - y,
    }
}

fn merge_overlapping(mut areas: Vec<Area>) -> Vec<Area> {
    let mut index = 0;
    while index < areas.len() {
        match (index + 1..areas.len()).find(|&other| overlap(areas[index], areas[other])) {
            Some(other) => {
                areas[index] = around(areas[index], areas.swap_remove(other));
                index = 0;
            }
            None => index += 1,
        }
    }
    areas
}

fn is_flat(pixels: impl Iterator<Item = usize>, frame: &Frame) -> bool {
    let mut low = [255u8; 3];
    let mut high = [0u8; 3];
    for at in pixels {
        for channel in 0..3 {
            let value = frame.bgra[at * 4 + channel];
            low[channel] = low[channel].min(value);
            high[channel] = high[channel].max(value);
            if high[channel].saturating_sub(low[channel]) > FLAT_SPREAD {
                return false;
            }
        }
    }
    true
}

fn runs_between_gaps(length: usize, flat: impl Fn(usize) -> bool) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for line in (0..length).filter(|&line| !flat(line)) {
        match runs.last_mut() {
            Some(run) if line - run.1 < MIN_GAP => run.1 = line + 1,
            _ => runs.push((line, line + 1)),
        }
    }
    if let Some(first) = runs.first_mut() {
        if first.0 < MIN_GAP {
            first.0 = 0;
        }
    }
    if let Some(last) = runs.last_mut() {
        if length - last.1 < MIN_GAP {
            last.1 = length;
        }
    }
    runs
}

fn split_at_gaps(frame: &Frame, area: Area, found: &mut Vec<Area>) {
    if area.width < MIN_SIDE || area.height < MIN_SIDE {
        return;
    }
    let row = |y: usize| {
        let start = (area.y + y) * frame.width + area.x;
        is_flat(start..start + area.width, frame)
    };
    let rows = runs_between_gaps(area.height, row);
    if rows != [(0, area.height)] {
        for (start, end) in rows {
            split_at_gaps(frame, Area { y: area.y + start, height: end - start, ..area }, found);
        }
        return;
    }
    let column = |x: usize| {
        let top = area.y * frame.width + area.x + x;
        is_flat((0..area.height).map(|y| top + y * frame.width), frame)
    };
    let columns = runs_between_gaps(area.width, column);
    if columns != [(0, area.width)] {
        for (start, end) in columns {
            split_at_gaps(frame, Area { x: area.x + start, width: end - start, ..area }, found);
        }
        return;
    }
    found.push(area);
}

fn with_margin(frame: &Frame, area: Area) -> Area {
    let x = area.x.saturating_sub(BLOCK);
    let y = area.y.saturating_sub(BLOCK);
    Area {
        x,
        y,
        width: (area.x + area.width + BLOCK).min(frame.width) - x,
        height: (area.y + area.height + BLOCK).min(frame.height) - y,
    }
}

fn squares(area: Area) -> Vec<Area> {
    let side = area.width.min(area.height);
    let long = area.width.max(area.height);
    if long <= side * 2 {
        return vec![area];
    }
    let count = long.div_ceil(side);
    (0..count)
        .map(|step| {
            let offset = (long - side) * step / (count - 1);
            let (x, y) = if area.width > area.height { (offset, 0) } else { (0, offset) };
            Area { x: area.x + x, y: area.y + y, width: side, height: side }
        })
        .collect()
}

pub fn pictures(frame: &Frame) -> Vec<Area> {
    let blocks = Blocks::of(frame);
    let mut split = Vec::new();
    for region in merge_overlapping(blocks.regions()) {
        if blocks.mostly_filled(region) {
            split_at_gaps(frame, with_margin(frame, region), &mut split);
        }
    }
    let mut found: Vec<Area> = split.into_iter().flat_map(squares).collect();
    found.sort_by_key(|area| (std::cmp::Reverse(area.width * area.height), area.y, area.x));
    found.truncate(MAX_FOUND);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKGROUND: u8 = 32;

    fn screen(width: usize, height: usize) -> Frame {
        Frame { left: 0, top: 0, width, height, bgra: vec![BACKGROUND; width * height * 4] }
    }

    fn area(x: usize, y: usize, width: usize, height: usize) -> Area {
        Area { x, y, width, height }
    }

    fn paint(frame: &mut Frame, area: Area, colour: impl Fn(usize, usize) -> u32) {
        for y in area.y..area.y + area.height {
            for x in area.x..area.x + area.width {
                let at = (y * frame.width + x) * 4;
                frame.bgra[at..at + 4].copy_from_slice(&colour(x, y).to_le_bytes());
            }
        }
    }

    fn photo(frame: &mut Frame, area: Area) {
        paint(frame, area, |x, y| {
            let mixed = (x as u32).wrapping_mul(73_856_093) ^ (y as u32).wrapping_mul(19_349_663);
            mixed.wrapping_mul(2_654_435_761) >> 4
        });
    }

    fn with_photos(width: usize, height: usize, areas: &[Area]) -> Frame {
        let mut frame = screen(width, height);
        for &area in areas {
            photo(&mut frame, area);
        }
        frame
    }

    #[test]
    fn a_flat_screen_has_no_pictures() {
        assert_eq!(pictures(&screen(640, 480)), Vec::new());
    }

    #[test]
    fn a_picture_is_found_with_its_exact_edges() {
        for picture in [area(64, 64, 128, 128), area(67, 70, 128, 128)] {
            assert_eq!(pictures(&with_photos(640, 480, &[picture])), vec![picture]);
        }
    }

    #[test]
    fn a_picture_with_a_plain_edge_is_found_whole_wherever_it_sits() {
        for shift in 0..BLOCK {
            let picture = area(64 + shift, 64 + shift, 128, 128);
            let mut frame = screen(640, 480);
            paint(&mut frame, picture, |x, y| if (x + y) % 2 == 0 { 0x00c8_c8c8 } else { 0x0080_8080 });
            photo(&mut frame, area(picture.x + 6, picture.y + 6, 116, 116));
            assert_eq!(pictures(&frame), vec![picture], "shifted by {shift}");
        }
    }

    #[test]
    fn each_thumbnail_in_a_folder_is_found_on_its_own() {
        let grid = [area(40, 40, 96, 96), area(160, 40, 96, 96), area(40, 176, 96, 96), area(160, 176, 96, 96)];
        assert_eq!(pictures(&with_photos(640, 480, &grid)), grid.to_vec());
    }

    #[test]
    fn a_tightly_packed_grid_is_split_at_its_thin_gaps() {
        let grid = [area(64, 64, 96, 96), area(164, 64, 96, 96), area(64, 164, 96, 96), area(164, 164, 96, 96)];
        assert_eq!(pictures(&with_photos(640, 480, &grid)), grid.to_vec());
    }

    #[test]
    fn a_strip_with_no_gaps_is_cut_into_squares() {
        let found = pictures(&with_photos(640, 480, &[area(64, 64, 384, 96)]));
        assert_eq!(found, [64, 160, 256, 352].map(|x| area(x, 64, 96, 96)).to_vec());
    }

    #[test]
    fn pieces_whose_rectangles_overlap_become_one() {
        let pieces = [area(64, 64, 32, 160), area(64, 192, 160, 32), area(128, 64, 96, 96)];
        assert_eq!(pictures(&with_photos(640, 480, &pieces)), vec![area(64, 64, 160, 160)]);
    }

    #[test]
    fn icons_and_lines_of_text_are_left_out() {
        let small = [area(40, 40, 32, 32), area(40, 120, 400, 16), area(40, 200, 48, 300)];
        assert_eq!(pictures(&with_photos(640, 520, &small)), Vec::new());
    }

    #[test]
    fn a_mostly_empty_outline_is_left_out() {
        let outline = [area(64, 64, 256, 16), area(64, 304, 256, 16), area(64, 64, 16, 256), area(304, 64, 16, 256)];
        assert_eq!(pictures(&with_photos(640, 480, &outline)), Vec::new());
    }

    #[test]
    fn a_two_colour_pattern_is_not_a_picture() {
        let mut frame = screen(640, 480);
        paint(&mut frame, area(64, 64, 256, 256), |x, y| if (x + y) % 2 == 0 { 0xffff_ffff } else { 0 });
        assert_eq!(pictures(&frame), Vec::new());
    }

    #[test]
    fn only_the_largest_are_kept() {
        let mut grid: Vec<Area> = (0..20).map(|at| area(16 + at % 5 * 128, 16 + at / 5 * 128, 80, 80)).collect();
        grid[19] = area(16 + 4 * 128, 16 + 3 * 128, 104, 104);
        let found = pictures(&with_photos(672, 536, &grid));
        assert_eq!(found.len(), 8);
        assert_eq!(found[0], grid[19]);
    }

    #[test]
    fn a_screen_too_small_for_a_block_has_no_pictures() {
        assert_eq!(pictures(&screen(4, 4)), Vec::new());
        assert_eq!(pictures(&screen(0, 0)), Vec::new());
    }
}
