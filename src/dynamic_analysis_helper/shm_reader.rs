//! Bounded streaming fallback and dirty-page reader. No full-size bitmap buffer.
use super::*;
use std::io::{Read, Seek, SeekFrom};
pub(super) const SWITCH_END: usize = SHM_SIZE + 64 + 65536 * 48;
const PAGE_SIZE: usize = 4096;
const DIRTY_BYTES: usize = SHM_SIZE / PAGE_SIZE / 8;
const CAPACITY: usize = 4096;
const RECORD_SIZE: usize = 368;
const RECORD_START: usize = SWITCH_END + 64 + DIRTY_BYTES;
const END: usize = RECORD_START + CAPACITY * RECORD_SIZE;
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

pub(super) fn read<R: Read + Seek>(reader: &mut R) -> eyre::Result<DynamicInfoFromInstrumentation> {
    let len = reader.seek(SeekFrom::End(0))? as usize;
    let mut result = DynamicInfoFromInstrumentation::default();
    let mut dirty = None;
    if len > SWITCH_END {
        eyre::ensure!(len == END, "truncated/unknown summary extension size");
        reader.seek(SeekFrom::Start(SWITCH_END as u64))?;
        let mut header = [0; 64];
        reader.read_exact(&mut header)?;
        eyre::ensure!(
            &header[..8] == b"AGEX0001"
                && u32_at(&header, 8) == 1
                && u32_at(&header, 12) == 4096
                && u32_at(&header, 16) == DIRTY_BYTES as u32
                && u32_at(&header, 20) == CAPACITY as u32
                && u32_at(&header, 24) == RECORD_SIZE as u32
                && u32_at(&header, 28) & !3 == 0,
            "invalid summary extension header"
        );
        if u32_at(&header, 28) & 1 != 0 {
            let mut index = vec![0; DIRTY_BYTES];
            reader.read_exact(&mut index)?;
            dirty = Some(index);
        }
        if u32_at(&header, 28) & 2 != 0 {
            result.operand_measurement_complete = Some(u64_at(&header, 40) == 0);
            reader.seek(SeekFrom::Start(RECORD_START as u64))?;
            let mut record = [0; RECORD_SIZE];
            for _ in 0..CAPACITY {
                reader.read_exact(&mut record)?;
                decode_operand(&record, &mut result)?;
            }
        }
    }
    let mut page = [0; PAGE_SIZE];
    let mut position = None;
    for start in (0..len.min(SHM_SIZE)).step_by(PAGE_SIZE) {
        let id = start / PAGE_SIZE;
        if dirty
            .as_ref()
            .is_some_and(|index| index[id / 8] & (1 << (id % 8)) == 0)
        {
            continue;
        }
        let n = PAGE_SIZE.min(len.min(SHM_SIZE) - start);
        if position != Some(start) {
            reader.seek(SeekFrom::Start(start as u64))?;
        }
        reader.read_exact(&mut page[..n])?;
        position = Some(start + n);
        for (i, count) in page[..n].iter().enumerate().filter(|(_, n)| **n > 0) {
            let offset = start + i;
            let function_start = MAX_API_SIZE * MAX_JUMPS_SIZE * 2;
            if offset < function_start {
                let api = offset / (MAX_JUMPS_SIZE * 2);
                let jump = (offset / 2) % MAX_JUMPS_SIZE;
                let hit = result
                    .jumps_within_api_execution
                    .entry(api)
                    .or_default()
                    .entry(jump)
                    .or_insert_with(|| DynamicJumpInfo {
                        jump_id: jump,
                        ..Default::default()
                    });
                hit.count_saturated |= *count == 255;
                if offset % 2 == 1 {
                    hit.jump_true_count += u64::from(*count);
                } else {
                    hit.jump_false_count += u64::from(*count);
                }
            } else {
                let api = (offset - function_start) / MAX_FUNCS_SIZE;
                let func = (offset - function_start) % MAX_FUNCS_SIZE;
                result
                    .funcs_within_api_execution
                    .entry(api)
                    .or_default()
                    .insert(func, u64::from(*count));
                if *count == 255 {
                    result
                        .saturated_functions
                        .entry(api)
                        .or_default()
                        .insert(func);
                }
            }
        }
    }
    if len > SHM_SIZE {
        eyre::ensure!(
            len == SWITCH_END || len == END,
            "truncated/invalid switch extension size"
        );
        reader.seek(SeekFrom::Start(SHM_SIZE as u64))?;
        let mut ext = vec![0; SWITCH_END - SHM_SIZE];
        reader.read_exact(&mut ext)?;
        branch_metadata::decode_switch_region(&ext, &mut result)?;
    }
    Ok(result)
}
fn decode_operand(r: &[u8], result: &mut DynamicInfoFromInstrumentation) -> eyre::Result<()> {
    let total = u64_at(r, 360);
    if total == 0 {
        return Ok(());
    }
    let (api, jump, side, kind) = (
        u32_at(r, 0) as usize,
        u32_at(r, 4) as usize,
        u32_at(r, 8),
        u32_at(r, 12),
    );
    eyre::ensure!(
        api > 0 && api < MAX_API_SIZE && jump > 0 && jump < MAX_JUMPS_SIZE && side < 2,
        "invalid operand summary IDs"
    );
    let mut summary = OperandSummary {
        execution_count: total,
        ..Default::default()
    };
    match kind {
        1 | 4 => {
            summary.kind = if kind == 4 { "switch" } else { "integer" }.into();
            if (1..=64).contains(&u32_at(r, 352)) {
                summary.bitwidth = Some(u32_at(r, 352));
                summary.signed_min = Some(u64_at(r, 16) as i64);
                summary.signed_max = Some(u64_at(r, 24) as i64);
            }
            summary.bitmask_or = Some(u64_at(r, 56));
            summary.bitmask_and = Some(u64_at(r, 64));
            summary.raw_min = Some(u64_at(r, 72));
            summary.raw_max = Some(u64_at(r, 80));
            summary.dropped_value_count = u64_at(r, 88);
            for offset in (96..352).step_by(16) {
                let n = u64_at(r, offset + 8);
                if n > 0 {
                    summary.values.insert(u64_at(r, offset), n);
                }
            }
        }
        2 => {
            summary.kind = "pointer".into();
            summary.null_count = u64_at(r, 16);
            summary.non_null_count = u64_at(r, 24);
        }
        3 => {
            summary.kind = "float".into();
            summary.finite_count = u64_at(r, 32);
            summary.nan_count = u64_at(r, 40);
            summary.inf_count = u64_at(r, 48);
        }
        _ => eyre::bail!("unknown operand summary kind"),
    }
    // Pointer/float records never decode or serialize raw value storage.
    let hit = result
        .jumps_within_api_execution
        .entry(api)
        .or_default()
        .entry(jump)
        .or_insert_with(|| DynamicJumpInfo {
            jump_id: jump,
            ..Default::default()
        });
    if kind == 4 {
        hit.switch_operand_distribution = summary.values.clone();
        hit.switch_operand_distribution_dropped_count = summary.dropped_value_count;
    }
    hit.operand_summaries.insert(side, summary);
    Ok(())
}
