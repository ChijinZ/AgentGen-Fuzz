//! Append-only extension after AGSW0001. Readers consume only exited processes.
use super::{read_u32, read_u64, SHM_SIZE};
pub const SWITCH_END: usize = SHM_SIZE + 64 + 65536 * 48;
pub const MAGIC: &[u8; 8] = b"AGEX0001";
pub const PAGE_SIZE: usize = 4096;
pub const DIRTY_BYTES: usize = SHM_SIZE / PAGE_SIZE / 8;
pub const CAPACITY: usize = 4096;
pub const RECORD_SIZE: usize = 368;
pub const RECORD_START: usize = SWITCH_END + 64 + DIRTY_BYTES;
pub const END: usize = RECORD_START + CAPACITY * RECORD_SIZE;

pub fn mark_dirty(mmap: &mut [u8], offset: usize) {
    let page = offset / PAGE_SIZE;
    mmap[SWITCH_END + 64 + page / 8] |= 1 << (page % 8);
}
fn add(record: &mut [u8], offset: usize) {
    let n = read_u64(record, offset).saturating_add(1);
    record[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
}
/// kind=1 unsigned raw integer bits (width supplied by staticinfo), 2 pointer
/// category (bits is ONLY 0/1), 3 float category (0 finite, 1 NaN, 2 infinity).
pub fn record(
    mmap: &mut [u8],
    api: usize,
    jump: usize,
    side: u32,
    kind: u32,
    bits: u64,
    width: u32,
) {
    let hash =
        (api as usize).wrapping_mul(0x9e3779b1) ^ jump.wrapping_mul(0x85ebca77) ^ side as usize;
    for probe in 0..32 {
        let start = RECORD_START + ((hash.wrapping_add(probe)) % CAPACITY) * RECORD_SIZE;
        let r = &mut mmap[start..start + RECORD_SIZE];
        let total = read_u64(r, 360);
        if total != 0
            && !(read_u32(r, 0) == api as u32
                && read_u32(r, 4) == jump as u32
                && read_u32(r, 8) == side
                && read_u32(r, 12) == kind)
        {
            continue;
        }
        r[0..4].copy_from_slice(&(api as u32).to_le_bytes());
        r[4..8].copy_from_slice(&(jump as u32).to_le_bytes());
        r[8..12].copy_from_slice(&side.to_le_bytes());
        r[12..16].copy_from_slice(&kind.to_le_bytes());
        match kind {
            2 => add(r, if bits == 0 { 16 } else { 24 }),
            3 => add(
                r,
                match bits {
                    0 => 32,
                    1 => 40,
                    _ => 48,
                },
            ),
            1 | 4 => {
                if (1..=64).contains(&width) {
                    let signed = ((bits << (64 - width)) as i64) >> (64 - width);
                    let min = if total == 0 {
                        signed
                    } else {
                        (read_u64(r, 16) as i64).min(signed)
                    };
                    let max = if total == 0 {
                        signed
                    } else {
                        (read_u64(r, 24) as i64).max(signed)
                    };
                    r[16..24].copy_from_slice(&min.to_le_bytes());
                    r[24..32].copy_from_slice(&max.to_le_bytes());
                    r[352..356].copy_from_slice(&width.to_le_bytes());
                }
                let or = read_u64(r, 56) | bits;
                let and = if total == 0 {
                    bits
                } else {
                    read_u64(r, 64) & bits
                };
                let min = if total == 0 {
                    bits
                } else {
                    read_u64(r, 72).min(bits)
                };
                let max = if total == 0 {
                    bits
                } else {
                    read_u64(r, 80).max(bits)
                };
                for (offset, value) in [(56, or), (64, and), (72, min), (80, max)] {
                    r[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                }
                let mut recorded = false;
                for i in 0..16 {
                    let offset = 96 + i * 16;
                    if read_u64(r, offset + 8) == 0 || read_u64(r, offset) == bits {
                        r[offset..offset + 8].copy_from_slice(&bits.to_le_bytes());
                        add(r, offset + 8);
                        recorded = true;
                        break;
                    }
                }
                if !recorded {
                    add(r, 88);
                }
            }
            _ => return,
        }
        add(r, 360);
        return;
    }
    add(mmap, SWITCH_END + 40);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn table_capacity_and_probe_cost_are_bounded() {
        let mut mmap = memmap::MmapOptions::new().len(END).map_anon().unwrap();
        for jump in 1..6000 {
            record(&mut mmap, 1, jump, 0, 1, jump as u64, 32);
        }
        let used = mmap[RECORD_START..]
            .chunks_exact(RECORD_SIZE)
            .filter(|r| read_u64(r, 360) > 0)
            .count();
        assert!(used <= CAPACITY);
        assert!(read_u64(&mmap, SWITCH_END + 40) > 0);
        // No allocation or table growth occurs after capacity/probe overflow.
        assert_eq!(mmap.len(), END);
    }
}
