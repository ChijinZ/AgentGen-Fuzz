//! Shared-memory ABI: API slots are one-based indices into staticinfo.APIs.
use memmap::{MmapMut, MmapOptions};
use std::{
    cell::RefCell,
    fs::OpenOptions,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

mod summary;
static OPERANDS_ENABLED: AtomicBool = AtomicBool::new(false);

struct Runtime {
    mmap: Option<MmapMut>,
    disabled: bool,
}
static RUNTIME: Mutex<Runtime> = Mutex::new(Runtime {
    mmap: None,
    disabled: false,
});
thread_local! { static API_STACK: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) }; }

/// Bytes [0, SHM_SIZE) are the unchanged legacy ABI (no new header).
pub const SHM_SIZE: usize = 1 << 28;
// Little endian append-only extension v1: 64-byte header, open-addressed records.
// Header: magic[8], version:u32, record_size:u32, capacity:u32, reserved:u32,
// dropped:u64, reserved[32]. Record: api:u32, jump:u32, arm:u32, kind:u32,
// bitwidth:u32, reserved:u32, value_bits:u64, count:u64, reserved:u64.
// kind=1: exact arm ID; kind=2: legacy operand (width unavailable).
pub const SWITCH_MAGIC: &[u8; 8] = b"AGSW0001";
pub const SWITCH_CAPACITY: usize = 65536;
pub const SWITCH_RECORD_SIZE: usize = 48;
pub const SWITCH_HEADER_SIZE: usize = 64;
pub const EXTENDED_SHM_SIZE: usize = summary::END;

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
fn record_switch(jump: i64, arm: u32, width: u32, bits: u64, kind: u32) {
    if jump <= 0 || jump as usize >= MAX_JUMPS_SIZE {
        return;
    }
    API_STACK.with(|stack| {
        let Some(api) = stack.borrow().last().copied() else {
            return;
        };
        if api == 0 || api >= MAX_API_SIZE {
            return;
        }
        let mut runtime = RUNTIME.lock().unwrap();
        let Some(mmap) = runtime.mmap.as_mut() else {
            return;
        };
        let ext = &mut mmap[SHM_SIZE..summary::SWITCH_END];
        let key_value = if kind == 2 { bits } else { arm as u64 };
        let hash = (api as u64).wrapping_mul(0x9e3779b185ebca87)
            ^ (jump as u64).wrapping_mul(0xc2b2ae3d27d4eb4f)
            ^ key_value;
        for probe in 0..32 {
            let slot = (hash as usize).wrapping_add(probe) % SWITCH_CAPACITY;
            let offset = SWITCH_HEADER_SIZE + slot * SWITCH_RECORD_SIZE;
            let record = &mut ext[offset..offset + SWITCH_RECORD_SIZE];
            let count = read_u64(record, 32);
            if count == 0
                || (read_u32(record, 0) == api as u32
                    && read_u32(record, 4) == jump as u32
                    && read_u32(record, 8) == arm
                    && read_u32(record, 12) == kind
                    && read_u32(record, 16) == width
                    && (kind != 2 || read_u64(record, 24) == bits))
            {
                record[0..4].copy_from_slice(&(api as u32).to_le_bytes());
                record[4..8].copy_from_slice(&(jump as u32).to_le_bytes());
                record[8..12].copy_from_slice(&arm.to_le_bytes());
                record[12..16].copy_from_slice(&kind.to_le_bytes());
                record[16..20].copy_from_slice(&width.to_le_bytes());
                record[24..32].copy_from_slice(&bits.to_le_bytes());
                // Commit count last. Readers consume files after process exit.
                record[32..40].copy_from_slice(&count.saturating_add(1).to_le_bytes());
                return;
            }
        }
        let dropped = read_u64(ext, 24).saturating_add(1);
        ext[24..32].copy_from_slice(&dropped.to_le_bytes());
    });
}
pub const MAX_JUMPS_SIZE: usize = 1 << 19;
pub const TRUE_FALSE_SIZE: usize = 1 << 1;
pub const MAX_FUNCS_SIZE: usize = 1 << 20;
pub const MAX_API_SIZE: usize = 1 << 7;

fn branch_offset(api: usize, jump: usize, direction: i8) -> Option<usize> {
    if api == 0
        || api >= MAX_API_SIZE
        || jump == 0
        || jump >= MAX_JUMPS_SIZE
        || !(0..=1).contains(&direction)
    {
        return None;
    }
    Some(api * MAX_JUMPS_SIZE * TRUE_FALSE_SIZE + jump * TRUE_FALSE_SIZE + direction as usize)
}
fn function_offset(api: usize, func: usize) -> Option<usize> {
    if api == 0 || api >= MAX_API_SIZE || func == 0 || func >= MAX_FUNCS_SIZE {
        return None;
    }
    Some(MAX_API_SIZE * MAX_JUMPS_SIZE * TRUE_FALSE_SIZE + api * MAX_FUNCS_SIZE + func)
}
fn increment(offset: impl FnOnce(usize) -> Option<usize>) {
    API_STACK.with(|stack| {
        let Some(api) = stack.borrow().last().copied() else {
            return;
        };
        let Some(offset) = offset(api) else {
            return;
        };
        let mut runtime = RUNTIME.lock().unwrap();
        if let Some(mmap) = runtime.mmap.as_mut() {
            summary::mark_dirty(mmap, offset);
            mmap[offset] = mmap[offset].saturating_add(1);
        }
    });
}
fn operand(jump: i64, side: u32, kind: u32, bits: u64, width: u32) {
    if !OPERANDS_ENABLED.load(Ordering::Relaxed) {
        return;
    }
    API_STACK.with(|stack| {
        let Some(api) = stack.borrow().last().copied() else {
            return;
        };
        if branch_offset(api, jump as usize, 0).is_none() {
            return;
        }
        let mut runtime = RUNTIME.lock().unwrap();
        if let Some(mmap) = runtime.mmap.as_mut() {
            summary::record(mmap, api, jump as usize, side, kind, bits, width);
        }
    });
}
#[no_mangle]
pub extern "C" fn __my_instr_function_enter(func_id: i64) {
    increment(|api| function_offset(api, func_id as usize));
}
#[no_mangle]
pub extern "C" fn __my_instr_icmp_operand(
    branch_id: i64,
    _opcode: i64,
    predicate: i64,
    op1: i64,
    op2: i64,
    op1_type: i64,
    op2_type: i64,
    direction: i8,
) {
    increment(|api| branch_offset(api, branch_id as usize, direction));
    // LLVM 17 TypeIDs: Integer=13, Pointer=15. Unknown types are skipped.
    // predicate=-1 is a boolean combination, never an ICmp.
    if (32..=41).contains(&predicate) {
        for (side, value, ty) in [(0, op1, op1_type), (1, op2, op2_type)] {
            match ty & 0xffffffff {
                15 => operand(branch_id, side, 2, u64::from(value != 0), 0),
                13 => operand(branch_id, side, 1, value as u64, (ty as u64 >> 32) as u32),
                _ => (),
            }
        }
    }
}
#[no_mangle]
pub extern "C" fn __my_instr_fcmp_operand(
    branch_id: i64,
    _opcode: i64,
    predicate: i64,
    op1: f64,
    op2: f64,
    op1_type: i64,
    op2_type: i64,
    direction: i8,
) {
    increment(|api| branch_offset(api, branch_id as usize, direction));
    let _ = (predicate, op1_type, op2_type);
    for (side, value) in [(0, op1), (1, op2)] {
        operand(
            branch_id,
            side,
            3,
            if value.is_nan() {
                1
            } else if value.is_infinite() {
                2
            } else {
                0
            },
            0,
        );
    }
}
#[no_mangle]
pub extern "C" fn __my_instr_unknown_condition(branch_id: i64, direction: i8) {
    increment(|api| branch_offset(api, branch_id as usize, direction));
}
#[no_mangle]
pub extern "C" fn __my_instr_switch_operand(switch_id: i64, value: i64) {
    // Old callbacks carry no width/default metadata. Preserve raw bits and let
    // the reader normalize using static condition width; never guess default.
    record_switch(switch_id, 0, 0, value as u64, 2);
    operand(switch_id, 0, 4, value as u64, 0);
}
#[no_mangle]
pub extern "C" fn __my_instr_switch_arm_v1(switch_id: i64, arm: u32, bitwidth: u32, bits: u64) {
    if bitwidth == 0 {
        return;
    }
    let bits = if bitwidth < 64 {
        bits & ((1u64 << bitwidth) - 1)
    } else {
        bits
    };
    record_switch(switch_id, arm, bitwidth, bits, 1);
    operand(switch_id, 0, 4, bits, bitwidth);
}
#[no_mangle]
pub extern "C" fn __my_instr_api_enter(api_id: u64) {
    let api = api_id as usize;
    let mut runtime = RUNTIME.lock().unwrap();
    if runtime.disabled {
        return;
    }
    if runtime.mmap.is_none() {
        let Ok(path) = std::env::var("MY_DYNAMIC_INFO_FILE") else {
            runtime.disabled = true;
            return;
        };
        let mmap = (|| -> std::io::Result<MmapMut> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?;
            let old_len = file.metadata()?.len() as usize;
            if old_len > SHM_SIZE && old_len != EXTENDED_SHM_SIZE && old_len != summary::SWITCH_END
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unknown switch extension size",
                ));
            }
            file.set_len(EXTENDED_SHM_SIZE as u64)?;
            // Newly extended file bytes are zero. Touching every page used to
            // overwrite existing counters and forced 256 MiB allocation/input.
            let mut mmap = unsafe { MmapOptions::new().map_mut(&file)? };
            let ext = &mut mmap[SHM_SIZE..summary::SWITCH_END];
            if old_len <= SHM_SIZE {
                ext[0..8].copy_from_slice(SWITCH_MAGIC);
                ext[8..12].copy_from_slice(&1u32.to_le_bytes());
                ext[12..16].copy_from_slice(&(SWITCH_RECORD_SIZE as u32).to_le_bytes());
                ext[16..20].copy_from_slice(&(SWITCH_CAPACITY as u32).to_le_bytes());
            } else if &ext[0..8] != SWITCH_MAGIC
                || read_u32(ext, 8) != 1
                || read_u32(ext, 12) != SWITCH_RECORD_SIZE as u32
                || read_u32(ext, 16) != SWITCH_CAPACITY as u32
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unknown switch extension header",
                ));
            }
            if old_len != EXTENDED_SHM_SIZE {
                let header = &mut mmap[summary::SWITCH_END..summary::SWITCH_END + 64];
                header[..8].copy_from_slice(summary::MAGIC);
                for (offset, value) in [
                    (8, 1u32),
                    (12, 4096),
                    (16, summary::DIRTY_BYTES as u32),
                    (20, summary::CAPACITY as u32),
                    (24, summary::RECORD_SIZE as u32),
                    (28, u32::from(old_len == 0)),
                ] {
                    header[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                }
            } else if &mmap[summary::SWITCH_END..summary::SWITCH_END + 8] != summary::MAGIC
                || read_u32(&mmap, summary::SWITCH_END + 8) != 1
                || read_u32(&mmap, summary::SWITCH_END + 12) != summary::PAGE_SIZE as u32
                || read_u32(&mmap, summary::SWITCH_END + 16) != summary::DIRTY_BYTES as u32
                || read_u32(&mmap, summary::SWITCH_END + 20) != summary::CAPACITY as u32
                || read_u32(&mmap, summary::SWITCH_END + 24) != summary::RECORD_SIZE as u32
                || read_u32(&mmap, summary::SWITCH_END + 28) & !3 != 0
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unknown summary extension",
                ));
            }
            Ok(mmap)
        })();
        match mmap {
            Ok(mut mmap) => {
                let enabled = std::env::var("MY_OPERAND_SUMMARIES").as_deref() == Ok("1");
                if enabled {
                    mmap[summary::SWITCH_END + 28] |= 2;
                }
                OPERANDS_ENABLED.store(enabled, Ordering::Relaxed);
                runtime.mmap = Some(mmap);
            }
            Err(_) => {
                runtime.disabled = true;
                return;
            }
        }
    }
    // Invalid slots still balance exits and cannot escape the bitmap bounds.
    API_STACK.with(|stack| stack.borrow_mut().push(api));
}
#[no_mangle]
pub extern "C" fn __my_instr_api_exit(api_id: u64) {
    API_STACK.with(|stack| {
        let mut stack = stack.borrow_mut();
        if stack.last() == Some(&(api_id as usize)) {
            stack.pop();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offsets_roundtrip_and_reject_invalid_ids() {
        let offset = branch_offset(7, 123, 1).unwrap();
        assert_eq!(offset / (MAX_JUMPS_SIZE * 2), 7);
        assert_eq!((offset / 2) % MAX_JUMPS_SIZE, 123);
        assert_eq!(offset % 2, 1);
        assert!(branch_offset(128, 1, 0).is_none());
        assert!(branch_offset(1, MAX_JUMPS_SIZE, 0).is_none());
        assert!(branch_offset(1, 1, -1).is_none());
        assert!(function_offset(1, MAX_FUNCS_SIZE).is_none());
        assert!(function_offset(127, MAX_FUNCS_SIZE - 1).unwrap() < SHM_SIZE);
    }
    #[test]
    fn nested_and_thread_local_contexts() {
        API_STACK.with(|s| *s.borrow_mut() = vec![1, 2]);
        __my_instr_api_exit(2);
        API_STACK.with(|s| assert_eq!(*s.borrow(), vec![1]));
        std::thread::spawn(|| API_STACK.with(|s| assert!(s.borrow().is_empty())))
            .join()
            .unwrap();
        __my_instr_api_exit(1);
    }
    #[test]
    fn mmap_counters_are_saturating_and_separate_directions() {
        let file =
            std::env::temp_dir().join(format!("instrument-runtime-test-{}", std::process::id()));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&file)
            .unwrap();
        f.set_len(EXTENDED_SHM_SIZE as u64).unwrap();
        RUNTIME.lock().unwrap().mmap = Some(unsafe { MmapOptions::new().map_mut(&f).unwrap() });
        API_STACK.with(|s| s.borrow_mut().push(3));
        for _ in 0..300 {
            __my_instr_unknown_condition(17, 1);
        }
        __my_instr_unknown_condition(17, 0);
        __my_instr_function_enter(1234);
        __my_instr_unknown_condition(-1, 1);
        __my_instr_switch_arm_v1(44, 1, 32, u64::MAX);
        __my_instr_switch_arm_v1(44, 1, 32, u32::MAX as u64);
        __my_instr_switch_arm_v1(44, 0, 32, 7);
        __my_instr_switch_operand(44, -1);
        // Disabled by default, then explicitly enable bounded operand recording.
        __my_instr_icmp_operand(70, 53, 32, 1, 2, 13, 13, 1);
        OPERANDS_ENABLED.store(true, Ordering::Relaxed);
        for value in -20..20i64 {
            __my_instr_icmp_operand(
                71,
                53,
                40,
                value as u32 as i64,
                0,
                13 | (32i64 << 32),
                13 | (32i64 << 32),
                1,
            );
        }
        __my_instr_icmp_operand(72, 53, 32, 0, 0x123456789abcdef, 15, 15, 0);
        __my_instr_icmp_operand(72, 53, 32, 0x123456789abcdef, 0, 15, 15, 1);
        for value in [0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            __my_instr_fcmp_operand(73, 54, 1, value, 0.0, 3, 3, 1);
        }
        __my_instr_icmp_operand(74, 28, -1, 1, 0, 13, 13, 1);
        OPERANDS_ENABLED.store(false, Ordering::Relaxed);
        __my_instr_api_exit(3);
        let mut r = RUNTIME.lock().unwrap();
        let mmap = r.mmap.take().unwrap();
        assert_eq!(mmap[branch_offset(3, 17, 1).unwrap()], 255);
        assert_eq!(mmap[branch_offset(3, 17, 0).unwrap()], 1);
        assert_eq!(mmap[function_offset(3, 1234).unwrap()], 1);
        let records: Vec<_> = mmap[SHM_SIZE + SWITCH_HEADER_SIZE..summary::SWITCH_END]
            .chunks_exact(SWITCH_RECORD_SIZE)
            .filter(|record| read_u64(record, 32) != 0)
            .collect();
        assert_eq!(records.len(), 3);
        let case = records
            .iter()
            .find(|r| read_u32(r, 12) == 1 && read_u32(r, 8) == 1)
            .unwrap();
        assert_eq!(read_u64(case, 24), u32::MAX as u64);
        assert_eq!(read_u64(case, 32), 2);
        let default = records
            .iter()
            .find(|r| read_u32(r, 12) == 1 && read_u32(r, 8) == 0)
            .unwrap();
        assert_eq!(read_u64(default, 32), 1);
        let legacy = records.iter().find(|r| read_u32(r, 12) == 2).unwrap();
        assert_eq!(read_u64(legacy, 24), u64::MAX);
        assert_ne!(
            mmap[summary::SWITCH_END + 64 + (branch_offset(3, 17, 1).unwrap() / 4096) / 8],
            0
        );
        let summaries: Vec<_> = mmap[summary::RECORD_START..]
            .chunks_exact(summary::RECORD_SIZE)
            .filter(|r| read_u64(r, 360) > 0)
            .collect();
        assert_eq!(summaries.len(), 6);
        assert!(summaries
            .iter()
            .all(|r| ![70, 74].contains(&read_u32(r, 4))));
        let int = summaries
            .iter()
            .find(|r| read_u32(r, 4) == 71 && read_u32(r, 8) == 0)
            .unwrap();
        assert_eq!(read_u64(int, 360), 40);
        assert_eq!(
            (read_u64(int, 16) as i64, read_u64(int, 24) as i64),
            (-20, 19)
        );
        assert_eq!(read_u64(int, 88), 24);
        assert_eq!(
            (96..352)
                .step_by(16)
                .filter(|i| read_u64(int, *i + 8) > 0)
                .count(),
            16
        );
        for ptr in summaries.iter().filter(|r| read_u32(r, 4) == 72) {
            assert_eq!((read_u64(ptr, 16), read_u64(ptr, 24)), (1, 1));
            assert!(ptr[56..352].iter().all(|b| *b == 0));
        }
        let float = summaries
            .iter()
            .find(|r| read_u32(r, 4) == 73 && read_u32(r, 8) == 0)
            .unwrap();
        assert_eq!(
            (
                read_u64(float, 32),
                read_u64(float, 40),
                read_u64(float, 48)
            ),
            (1, 1, 2)
        );
        drop(mmap);
        std::fs::remove_file(file).unwrap();
    }
}
