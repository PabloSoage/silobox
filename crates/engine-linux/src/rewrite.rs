//! Changes the code of a program so that its system calls come to silobox.
//!
//! A `syscall` has two bytes and a jump needs five, so the instructions around it move with it
//! to a detour near the code, which ends by jumping back. Where not even that is possible the
//! `syscall` becomes an `int3`, a hundred times slower, that also leads to a detour.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::ops::Range;

use crate::wire::Section;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionBlock, InstructionInfoFactory, MemoryOperand, Mnemonic, OpKind, Register,
};

use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::memory::{has_libraries, is_apart};
use crate::thread;
use silobox_common::{Item, Piece, Writer};

const JUMP: usize = 5;
/// How many instructions at each side of a call may be needed for a jump to fit.
const AROUND: usize = 4;
/// How many to look at before a call that is in no function that is known.
const LOOK: usize = 12;
/// To be changed each time that this file makes code in another way.
const VERSION: u32 = 13;
/// The most a detour can take: a few instructions, larger when they move, and the way out.
const DETOUR: usize = 160;

/// Where each `int3` leads.
static TRAPS: Mutex<Option<HashMap<u64, u64>>> = Mutex::new(None);

/// All the traps, for a child to have them.
pub fn traps() -> Vec<(u64, u64)> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let all = traps.iter().flatten();
    all.map(|(&from, &to)| (from, to)).collect()
}

/// Changes all the traps. Not to be called with the lock of the container: they are only for
/// this process.
pub fn set_traps(new: &[(u64, u64)]) {
    let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let traps = traps.get_or_insert_default();
    traps.clear();
    traps.extend(new.iter().copied());
}

/// The detour for the `int3` at `address`, if it is one of ours.
pub fn trap(address: u64) -> Option<u64> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    traps.as_ref()?.get(&address).copied()
}

/// Where code comes from: the place in the section of the files, the size, and what tells the
/// contents from the ones that there have been there before.
pub type Origin = (u64, usize, u64);

/// Code of a file as it is after the changes, for processes to have it without a copy.
#[derive(Clone)]
pub struct Image {
    /// The code.
    pub code: Rc<Pages>,
    /// Its detours, and how far from it they have to be.
    pub detours: Option<Rc<Pages>>,
    /// The same.
    pub distance: u64,
    traps: Rc<Vec<(u64, u64)>>,
}

impl Image {
    /// Notes the traps of code that has been put at `base`.
    pub fn use_at(&self, base: u64) {
        add_traps(&self.traps, base);
    }
}

fn add_traps(new: &[(u64, u64)], base: u64) {
    if new.is_empty() {
        return;
    }
    let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let new = new.iter();
    traps
        .get_or_insert_default()
        .extend(new.map(|&(from, to)| (base.wrapping_add(from), base.wrapping_add(to))));
}

/// The traps in `code`, that is at `base`, from there.
fn traps_of(code: &[u8], base: u64) -> Vec<(u64, u64)> {
    let end = base + code.len() as u64;
    traps()
        .into_iter()
        .filter(|(from, _)| (base..end).contains(from))
        .map(|(from, to)| (from - base, to.wrapping_sub(base)))
        .collect()
}

/// Code that has already been changed, for the next process that has the same.
struct Ready {
    before: Vec<u8>,
    after: Vec<u8>,
    detours: Vec<u8>,
    /// From the code to its detours.
    distance: u64,
    /// From the start of the code.
    traps: Vec<(u64, u64)>,
}

/// All the code already changed in a container. All of it is the same wherever it is, if the
/// detours are at the same distance.
#[derive(Default)]
pub struct Codes {
    ready: Vec<Ready>,
    size: usize,
    /// What comes from files. There may be several, with the detours in other places.
    images: HashMap<Origin, Vec<Image>>,
    /// Where there is code in the file that is being put in memory, and where in it that starts.
    parts: Option<(Vec<Range<u64>>, u64)>,
    /// That file.
    file: Data,
}

impl Codes {
    /// Tells where there is code in the file that is going to memory, from `offset` on.
    pub fn look_in(&mut self, file: &Data, offset: u64) {
        self.parts = crate::elf::code(file).map(|parts| (parts, offset));
        self.file = file.same();
    }

    /// Forgets the file.
    pub fn look_anywhere(&mut self) {
        self.parts = None;
        self.file = Data::default();
    }

    /// The same for what is `after` that start.
    pub fn parts(&self, after: u64) -> Option<Vec<Range<usize>>> {
        let (parts, offset) = self.parts.as_ref()?;
        let from = |at: u64| at.saturating_sub(offset + after) as usize;
        let parts = parts.iter().map(|p| from(p.start)..from(p.end));
        Some(parts.filter(|p| !p.is_empty()).collect())
    }

    /// Where the functions that the file tells about are, in the same way.
    pub fn functions(&self, after: u64) -> Vec<Range<usize>> {
        let Some((_, offset)) = &self.parts else {
            return Vec::new();
        };
        let from = |at: u64| at.saturating_sub(offset + after) as usize;
        let all = crate::elf::functions(&self.file).into_iter();
        let all = all.map(|f| from(f.start)..from(f.end));
        all.filter(|f| !f.is_empty()).collect()
    }

    /// The whole pages, of the first `size` bytes, out of which there is no code.
    pub fn around(&self, size: u64) -> Range<u64> {
        const PAGE: u64 = crate::memory::PAGE;
        let Some(parts) = self.parts(0) else {
            return 0..size;
        };
        let start = parts.iter().map(|p| p.start as u64).min().unwrap_or(size);
        let end = parts.iter().map(|p| p.end as u64).max().unwrap_or(0);
        let start = (start / PAGE * PAGE).min(size);
        start..end.next_multiple_of(PAGE).clamp(start, size)
    }

    /// Tells that a part of the file is not going to memory with the rest.
    pub fn skip(&mut self, size: u64) {
        if let Some((_, offset)) = &mut self.parts {
            *offset += size;
        }
    }

    /// Too little to be worth it, and the most to keep.
    const LEAST: usize = 16 << 10;
    const MOST: usize = 256 << 20;

    /// Changes `code`, which is at `base`, if it was seen before. `room` tells whether the
    /// detours can be at an address, and gets them.
    pub fn reuse(
        &self,
        code: &mut [u8],
        base: u64,
        mut room: impl FnMut(u64, &[u8]) -> bool,
    ) -> bool {
        for ready in &self.ready {
            if ready.before != code {
                continue;
            }
            if ready.detours.is_empty() || room(base.wrapping_add(ready.distance), &ready.detours) {
                code.copy_from_slice(&ready.after);
                add_traps(&ready.traps, base);
                return true;
            }
        }
        false
    }

    /// Keeps code to use it again.
    pub fn keep(&mut self, before: Vec<u8>, code: &[u8], base: u64, detours: u64, bytes: &[u8]) {
        let size = before.len() * 2 + bytes.len();
        if before.len() < Self::LEAST || self.size + size > Self::MOST {
            return;
        }
        self.size += size;
        self.ready.push(Ready {
            before,
            after: code.to_vec(),
            detours: bytes.to_vec(),
            distance: detours.wrapping_sub(base),
            traps: traps_of(code, base),
        });
    }

    /// Which code can be used again by another container: the one made for the same slots.
    pub fn mark() -> String {
        let [block, pointer, scratch, other, _] = thread::slot_numbers();
        format!("{VERSION}-{block}-{pointer}-{scratch}-{other}")
    }

    /// Whether a mark is of another silobox, which made code in another way.
    pub fn is_other(mark: &str) -> bool {
        mark.split('-').next() != Some(VERSION.to_string().as_str())
    }

    /// Takes the code that other containers have left for the layer that starts at `start`.
    pub fn load(&mut self, start: u64, section: Section) -> Option<()> {
        let (items, all) = crate::pack::open(section).ok()?;
        for item in items {
            let numbers: Vec<u64> = item
                .path
                .split(':')
                .map(|n| n.parse().ok())
                .collect::<Option<_>>()?;
            let &[
                offset,
                size,
                distance,
                detours,
                detours_size,
                traps,
                traps_count,
            ] = &numbers[..]
            else {
                return None;
            };
            let Piece::File(at, _) = item.what else {
                return None;
            };
            let get = |at: u64, size: u64| all.get(at as usize..at.checked_add(size)? as usize);
            let words = get(traps, traps_count * 16)?.as_chunks::<8>().0;
            let words: Vec<_> = words.iter().map(|w| u64::from_le_bytes(*w)).collect();
            let image = Image {
                code: Pages::fixed(get(at, size)?)?,
                detours: match detours_size {
                    0 => None,
                    _ => Some(Pages::fixed(get(detours, detours_size)?)?),
                },
                distance,
                traps: Rc::new(words.as_chunks().0.iter().map(|&[a, b]| (a, b)).collect()),
            };
            let origin = (start + offset, size as usize, 0);
            self.images.entry(origin).or_default().push(image);
        }
        Some(())
    }

    /// Leaves the code of a layer for other containers, if there is something new.
    pub fn save(
        &self,
        layer: Range<u64>,
        make: impl FnOnce() -> std::io::Result<File>,
    ) -> std::io::Result<bool> {
        let mine = || {
            let all = self.images.iter().filter(|(o, _)| layer.contains(&o.0));
            all.flat_map(|(o, images)| images.iter().map(move |i| (o, i)))
        };
        if mine().all(|(_, image)| image.code.is_fixed()) {
            return Ok(false);
        }
        let mut writer = Writer::new(make()?)?;
        for (origin, image) in mine() {
            let mut put = |bytes: &[u8]| writer.pages(bytes);
            let code = put(image.code.bytes())?;
            let detours = image.detours.as_ref().map_or(&[][..], |d| d.bytes());
            let detours = (put(detours)?, detours.len());
            let traps: Vec<u8> = image
                .traps
                .iter()
                .flat_map(|t| [t.0.to_le_bytes(), t.1.to_le_bytes()])
                .flatten()
                .collect();
            let traps = (put(&traps)?, image.traps.len());
            writer.add(Item {
                path: format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    origin.0 - layer.start,
                    origin.1,
                    image.distance,
                    detours.0,
                    detours.1,
                    traps.0,
                    traps.1
                ),
                mode: 0,
                user: 0,
                group: 0,
                changed: (0, 0),
                what: Piece::File(code, origin.1 as u64),
            });
        }
        writer.finish()?;
        Ok(true)
    }

    /// What there is for the code of a file.
    pub fn images(&self, origin: &Origin) -> Vec<Image> {
        self.images.get(origin).cloned().unwrap_or_default()
    }

    /// Keeps the code of a file, for all the processes to have the same one. `detours` tells
    /// where they are, and what they have.
    pub fn keep_image(
        &mut self,
        origin: Origin,
        code: &[u8],
        base: u64,
        detours: (u64, &[u8]),
    ) -> Result<(), Errno> {
        let image = Image {
            code: Pages::with(code)?,
            detours: match detours.1 {
                [] => None,
                bytes => Some(Pages::with(bytes)?),
            },
            distance: detours.0.wrapping_sub(base),
            traps: Rc::new(traps_of(code, base)),
        };
        self.images.entry(origin).or_default().push(image);
        Ok(())
    }
}

/// A system call and what moves with it.
struct Site {
    /// Moved to before the call.
    before: Vec<Instruction>,
    call: Instruction,
    /// Moved to after it.
    after: Vec<Instruction>,
}

impl Site {
    fn start(&self) -> u64 {
        self.before.first().unwrap_or(&self.call).ip()
    }

    fn end(&self) -> u64 {
        self.after.last().unwrap_or(&self.call).next_ip()
    }
}

/// What has to change in a piece of code.
pub struct Plan {
    base: u64,
    sites: Vec<Site>,
    /// Loads of the thread pointer, which are changed in their place.
    pointers: Vec<u64>,
}

/// Finds what has to change in `code`, which is at `base`. Nothing if it can run as it is.
///
/// `parts` are the places where there is code, if they are known: in many libraries there are tables
/// between it, which may look like it. `functions` tells the ones that are known. Out of them only
/// what is surely code changes.
pub fn plan(
    code: &[u8],
    base: u64,
    parts: Option<Vec<Range<usize>>>,
    functions: impl FnOnce() -> Vec<Range<usize>>,
) -> Option<Plan> {
    let all = 0..code.len();
    let mut parts = parts.unwrap_or_else(|| Vec::from([all]));
    // Reading a whole program is slow, and much of what is mapped to run has nothing to change.
    // `e` is in all texts, but not before these.
    let is_other = |w: &[u8]| w[0] == 0x65 && (w[1] >= 0x80 || w[1] >> 4 == 4);
    let suspicious =
        |w: &[u8]| w[0] == 0x0f && matches!(w[1], 0x05 | 0xae) || w[0] == 0x64 || is_other(w);
    parts.retain_mut(|part| {
        *part = part.start.min(code.len())..part.end.min(code.len());
        code[part.clone()].windows(2).any(suspicious)
    });
    if parts.is_empty() {
        return None;
    }
    let reader = Reader {
        code,
        base,
        functions: functions(),
        targets: (0..code.len().div_ceil(64))
            .map(|_| AtomicU64::new(0))
            .collect(),
    };
    let (calls, pointers) = reader.read_all(&parts);
    let targets = &reader.targets;
    if calls.is_empty() && pointers.is_empty() {
        return None;
    }
    let is_target = |i: &Instruction| {
        let at = (i.ip() - base) as usize;
        targets[at / 64].load(Ordering::Relaxed) >> (at % 64) & 1 != 0
    };
    // The start of the code is where others may enter it.
    let mut taken = base;
    let sites = calls
        .into_iter()
        .filter_map(|(list, at)| {
            let site = surround(&list, at, taken, &is_target);
            // Too short to change. The processor does it, as long as Windows does not forget.
            if site.call.code() != Code::Syscall && ((site.end() - site.start()) as usize) < JUMP {
                return None;
            }
            taken = site.end();
            Some(site)
        })
        .collect();
    Some(Plan {
        base,
        sites,
        pointers,
    })
}

/// Instructions that are to be changed, with those around them, and which one it is.
type Calls = Vec<(Vec<Instruction>, usize)>;

/// Some instructions in a row, by their addresses. If two readers that started at different places
/// have seen the same ones, all that follows is the same too.
type Edge = Vec<u64>;

/// Reads code to find what has to change.
struct Reader<'a> {
    code: &'a [u8],
    base: u64,
    /// The functions that are known, in order.
    functions: Vec<Range<usize>>,
    /// Where jumps lead: a bit for each byte.
    targets: Vec<AtomicU64>,
}

/// What there is in a piece of the code.
#[derive(Default)]
struct Found {
    calls: Calls,
    pointers: Vec<u64>,
    /// What was read just before and after its two ends.
    start: Edge,
    end: Edge,
}

impl Reader<'_> {
    /// How much each thread reads at once.
    const PIECE: usize = 2 << 20;
    /// How much before a piece it starts: it takes a few instructions to find where they are.
    const BEFORE: usize = 1 << 10;

    /// Reads all the parts, large ones with several threads.
    fn read_all(&self, parts: &[Range<usize>]) -> (Calls, Vec<u64>) {
        let pieces: Vec<_> = parts
            .iter()
            .flat_map(|part| {
                let pieces = part.clone().step_by(Self::PIECE);
                pieces.map(move |start| (part, start..part.end.min(start + Self::PIECE)))
            })
            .collect();
        let count = std::thread::available_parallelism().map_or(1, |n| n.get());
        let (next, found) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
        let work = || {
            while let Some((part, piece)) = pieces.get(next.fetch_add(1, Ordering::Relaxed)) {
                let new = (piece.start, self.read(part, piece));
                found
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(new);
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..count.min(pieces.len()).min(16) {
                // If there cannot be more, the others do it.
                let _ = std::thread::Builder::new()
                    .stack_size(256 << 10)
                    .spawn_scoped(scope, work);
            }
            work();
        });
        let mut found = found.into_inner().unwrap_or_else(PoisonError::into_inner);
        found.sort_unstable_by_key(|f| f.0);
        let mut found: Vec<_> = found.into_iter().map(|f| f.1).collect();
        let agree = |i: usize| pieces[i].0 != pieces[i + 1].0 || found[i].end == found[i + 1].start;
        if !(0..pieces.len().saturating_sub(1)).all(agree) {
            // One started in the middle of an instruction, and did not notice.
            found = parts.iter().map(|part| self.read(part, part)).collect();
        }
        let (mut calls, mut pointers) = (Vec::new(), Vec::new());
        for mut piece in found {
            calls.append(&mut piece.calls);
            pointers.append(&mut piece.pointers);
        }
        (calls, pointers)
    }

    /// Whether what is at `at` is in a function that is known.
    fn is_known(&self, at: usize) -> bool {
        let next = self.functions.partition_point(|f| f.start <= at);
        next > 0 && at < self.functions[next - 1].end
    }

    /// Whether there is code around an instruction, and not a table that looks like it. `before`
    /// has what was read until there.
    fn is_sure(&self, i: &Instruction, before: &VecDeque<Instruction>) -> bool {
        let at = (i.ip() - self.base) as usize;
        if self.is_known(at) {
            return true;
        }
        let is_call = i.code() == Code::Syscall;
        // Nor are there others like these.
        if moves_pointer(i) {
            return true;
        }
        if !is_call {
            let far = i.memory_displacement64().cast_signed();
            let is_near = (-0x10_0000..0x2000).contains(&far);
            let is_whole = i.memory_size().size() == 8;
            // A fixed place in `gs`: nothing else has these bytes, and it is wrong to leave it.
            if is_near && i.memory_base() == Register::None && is_other(i) {
                return true;
            }
            // `dLite`, among the names that the libraries of Windows have next to their code, is
            // one too.
            let bytes = &self.code[at..at + i.len()];
            let is_text = bytes.iter().all(|b| matches!(b, 0 | b' '..=b'~'));
            // Without changing it, it only is slower. So if the file tells its functions, that is
            // all that counts.
            if !self.functions.is_empty()
                || is_text
                || !is_near
                || i.memory_base() != Register::None && !is_whole
                || !self.may_be(i)
            {
                return false;
            }
        }
        for previous in before
            .iter()
            .rev()
            .take(if is_call { LOOK } else { AROUND })
        {
            // A function may start after these.
            if !self.may_be(previous) {
                return false;
            }
            if matches!(
                previous.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch
            ) {
                break;
            }
            // The number of the call: what follows may then be anything.
            if is_call
                && matches!(previous.op0_register(), Register::EAX | Register::RAX)
                && matches!(
                    previous.mnemonic(),
                    Mnemonic::Mov | Mnemonic::Xor | Mnemonic::Lea | Mnemonic::Pop
                )
            {
                return true;
            }
        }
        let rest = &self.code[at + i.len()..];
        let next = Decoder::with_ip(64, rest, i.next_ip(), DecoderOptions::NONE);
        next.into_iter().take(2).all(|n| self.may_be(&n))
    }

    /// Whether a compiler, or a person, would write an instruction.
    fn may_be(&self, i: &Instruction) -> bool {
        let at = (i.ip() - self.base) as usize;
        let bytes = &self.code[at..(at + i.len()).min(self.code.len())];
        if i.is_invalid() || bytes.starts_with(&[0, 0]) {
            return false;
        }
        // The ones that change how the next is read: none twice, and not those for little else.
        let is_prefix = |b: &u8| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0..=0xf3);
        let prefixes: Vec<_> = bytes.iter().copied().take_while(is_prefix).collect();
        let is_nop = matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Endbr64);
        let is_twice = |(n, p): (usize, &u8)| prefixes[..n].contains(p);
        if !is_nop
            && (prefixes.iter().enumerate().any(is_twice)
                || prefixes
                    .iter()
                    .any(|p| matches!(p, 0x26 | 0x36 | 0x67) || *p == 0x65 && !is_other(i)))
        {
            return false;
        }
        // Nor what is for the oldest processors, near what these are.
        let is_old = bytes
            .get(prefixes.len())
            .is_some_and(|b| (0xd8..=0xdf).contains(b));
        let halves = Register::AH..=Register::BH;
        let is_half =
            |n: u32| i.op_kind(n) == OpKind::Register && halves.contains(&i.op_register(n));
        if is_old || (0..i.op_count()).any(is_half) {
            return false;
        }
        let has_memory = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        // With addresses of 64 bits, nobody writes one of 32 alone.
        if has_memory
            && !is_nop
            && i.memory_base() == Register::None
            && i.memory_index() == Register::None
            && i.segment_prefix() == Register::None
        {
            return false;
        }
        if i.code() == Code::Syscall {
            return true;
        }
        match i.flow_control() {
            FlowControl::ConditionalBranch
            | FlowControl::Call
            | FlowControl::UnconditionalBranch => {
                // Of the libraries of Windows there may be only a page here.
                const REACH: u64 = 16 << 20;
                let to = i.near_branch64();
                i.op0_kind() == OpKind::NearBranch64
                    && ((to.wrapping_sub(self.base) as usize) < self.code.len()
                        || is_apart(self.base) && to.abs_diff(i.ip()) < REACH)
            }
            FlowControl::Next | FlowControl::Return => {
                !i.is_privileged() || i.mnemonic() == Mnemonic::Hlt
            }
            FlowControl::IndirectBranch | FlowControl::IndirectCall => true,
            FlowControl::Interrupt => i.mnemonic() == Mnemonic::Int3,
            _ => i.mnemonic() == Mnemonic::Ud2,
        }
    }

    /// Reads a piece of a part.
    fn read(&self, part: &Range<usize>, piece: &Range<usize>) -> Found {
        let from = piece.start.saturating_sub(Self::BEFORE).max(part.start);
        let address = |at: usize| self.base + at as u64;
        let mine = address(piece.start)..address(piece.end);
        let code = &self.code[from..part.end];
        let mut out = Found::default();
        // The last ones, and how many of the next ones the last call still wants.
        let mut last: VecDeque<Instruction> = VecDeque::with_capacity(LOOK + 1);
        let mut missing = 0;
        let edge = |last: &VecDeque<Instruction>, next: &Instruction| {
            let all = last.iter().chain([next]);
            all.map(Instruction::ip).collect()
        };
        let mut decoder = Decoder::with_ip(64, code, address(from), DecoderOptions::NONE);
        let mut starts = self.functions.iter().map(|f| f.start).peekable();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            let here = instruction.ip();
            // After a table, reading goes on in the middle of anything until a function starts.
            let at = (here - self.base) as usize;
            while starts.next_if(|&s| s <= at).is_some() {}
            if let Some(&start) = starts.peek()
                && start < at + instruction.len()
                && decoder.set_position(start - from).is_ok()
            {
                decoder.set_ip(address(start));
                continue;
            }
            if here >= mine.start && out.start.is_empty() {
                out.start = edge(&last, &instruction);
            }
            if here >= mine.end && out.end.is_empty() {
                out.end = edge(&last, &instruction);
            }
            if missing > 0
                && let Some((list, _)) = out.calls.last_mut()
            {
                missing -= 1;
                list.push(instruction);
            } else if here >= mine.end {
                break;
            }
            if mine.contains(&here) {
                if instruction.op0_kind() == OpKind::NearBranch64 {
                    let at = instruction.near_branch64().wrapping_sub(self.base) as usize;
                    if at < self.code.len() {
                        self.targets[at / 64].fetch_or(1 << (at % 64), Ordering::Relaxed);
                    }
                }
                if instruction.code() == Code::Syscall || uses_thread(&instruction) {
                    if self.is_sure(&instruction, &last) {
                        let near = last.len().saturating_sub(AROUND);
                        let mut list: Vec<_> = last.iter().skip(near).copied().collect();
                        list.push(instruction);
                        out.calls.push((list, last.len() - near));
                        missing = AROUND;
                    }
                } else if loads_pointer(&instruction) && self.is_sure(&instruction, &last) {
                    out.pointers.push(here);
                }
            }
            if last.len() == LOOK {
                last.pop_front();
            }
            last.push_back(instruction);
        }
        out
    }
}

/// `mov REGISTER, fs:0`, how programs get the address of what belongs to their thread. The
/// system interface says that the first word there is that same address.
fn loads_pointer(i: &Instruction) -> bool {
    i.code() == Code::Mov_r64_rm64
        && i.segment_prefix() == Register::FS
        && i.op1_kind() == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0
        && i.len() == 9
}

/// Whether it asks the processor itself for the address of the thread, or changes it: Wine does it
/// each time that it goes from the code of Windows to its own, if the program is of 32 bits.
fn moves_pointer(i: &Instruction) -> bool {
    matches!(i.code(), Code::Rdfsbase_r64 | Code::Wrfsbase_r64)
}

/// Whether it only looks at `fs:0x28`, the number with which compilers of C watch over the stack.
fn loads_canary(i: &Instruction) -> bool {
    i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0x28
}

/// Whether it uses what is in `gs`, that programs of Linux leave alone. Those with code of
/// Windows inside, such as SQL Server, do not. What silobox has put there does not count. It never
/// does it among those libraries, which may have the same numbers for things of their own.
fn is_other(i: &Instruction) -> bool {
    /// What .NET puts in its code until it knows which one to use. It looks at what is there before
    /// it changes it.
    const NOT_YET: u64 = 0x1480;
    let at = i.memory_displacement64();
    i.segment_prefix() == Register::GS
        && !(i.memory_base() == Register::None
            && i.memory_index() == Register::None
            && (at == NOT_YET || !has_libraries(i.ip()) && thread::is_slot(at)))
}

/// Where there are instructions that use a fixed place of `gs`, found by their bytes alone. For
/// memory with data among the code, where nothing else can be told apart: hardly anything that is
/// not one of these looks like it.
pub fn fixed_places(code: &[u8]) -> Vec<Range<usize>> {
    /// All the places that Windows has there for a thread.
    const PLACES: u32 = 0x2000;
    /// `TlsSlots`.
    const NUMBERED: Range<u32> = 0x1480..0x1680;
    const LOAD: u8 = 0x8b;
    const LEA: u8 = 0x8d;
    let one = |at: usize| {
        let rest = &code[at + 1..];
        let mut next = 0;
        while matches!(rest.get(next)?, 0x66 | 0x40..=0x4f) {
            next += 1;
        }
        let operation = *rest.get(next)?;
        next += if operation == 0x0f { 2 } else { 1 };
        let place = u32::from_le_bytes(*rest.get(next + 2..)?.first_chunk()?);
        // An address that is alone. With an index, only to load one of the numbered places: the first
        // byte may be the last of the instruction before.
        let is_fixed = match *rest.get(next + 1)? {
            0x25 => operation != LEA,
            index => index & 7 == 5 && operation == LOAD && NUMBERED.contains(&place),
        };
        if rest.get(next)? & 0xc7 != 4 || !is_fixed || place >= PLACES || next > 4 {
            return None;
        }
        let i = Decoder::new(64, &code[at..], DecoderOptions::NONE).decode();
        (!i.is_invalid()).then(|| at..at + i.len())
    };
    let starts = code.iter().enumerate().filter(|(_, b)| **b == 0x65);
    starts.filter_map(|(at, _)| one(at)).collect()
}

/// Makes the code of libraries of Windows use the page that is instead of the one that Windows
/// [keeps](crate::memory::real). They have its address alone in an instruction, or load it in a
/// register. Returns whether there was any.
pub fn use_page_apart(code: &mut [u8]) -> bool {
    const HIGH_HALF: [u8; 2] = [0xfe, 0x7f];
    let mut found = false;
    for at in 2..code.len().saturating_sub(4) {
        if code[at + 3..at + 5] != HIGH_HALF {
            continue;
        }
        // `[ADDRESS]`, or `mov REGISTER, ADDRESS`, which can only be the start.
        let is_alone = code[at] == 0x25 && code[at - 1] & 0xc7 == 4;
        let is_loaded = code[at] & 0xf8 == 0xb8 && code[at + 1..at + 3] == [0, 0];
        if is_alone || is_loaded {
            let address = u32::from_le_bytes([code[at + 1], code[at + 2], 0xfe, 0x7f]);
            let real = crate::memory::real(address.into()) as u32;
            code[at + 1..at + 5].copy_from_slice(&real.to_le_bytes());
            found = true;
        }
    }
    found
}

/// The instruction to put in the place of one of a library of Windows that loads something of the
/// thread: a call, of the same size, that finds where to go in `gs`. Nothing has to be near it,
/// which matters because who loads these libraries gives addresses around them without asking. In
/// Windows nobody has anything below the stack, so there is room for where to come back.
fn direct(i: &Instruction) -> Option<Vec<u8>> {
    let size = match i.code() {
        Code::Mov_r64_rm64 => 8,
        Code::Mov_r32_rm32 => 4,
        _ => return None,
    };
    let is_load = i.op1_kind() == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && is_other(i)
        && has_libraries(i.ip());
    if !is_load {
        return None;
    }
    let slot = thread::load_slot(i.memory_displacement64(), size, i.op0_register().number())?;
    // What is before the operation does nothing in a call.
    let start: &[u8] = match i.len() {
        8 => &[0x65],
        9 => &[0x65, 0x48],
        _ => return None,
    };
    Some([start, &[0xff, 0x14, 0x25], &slot.to_le_bytes()].concat())
}

/// Whether it uses the memory of the thread, in a way that can be changed. Windows forgets where
/// that is each time that another thread has its turn. The fault that follows would be enough to
/// put it right, but Windows writes some kilobytes on the stack for it, and programs in Go have
/// stacks with less than that.
fn uses_thread(i: &Instruction) -> bool {
    let is_wide = |r: Register| r == Register::None || r.is_gpr64();
    if moves_pointer(i) {
        return true;
    }
    (i.segment_prefix() == Register::FS && !loads_pointer(i) && !loads_canary(i) || is_other(i))
        && (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory)
        && i.flow_control() == FlowControl::Next
        && is_wide(i.memory_base())
        && is_wide(i.memory_index())
        && !i.is_vsib()
}

/// The same instruction, with the address of the thread from where Windows does not touch it.
/// Neither the flags nor the stack can change.
fn without_segment(i: &Instruction, address: u64) -> Option<Vec<u8>> {
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(i);
    let used: Vec<_> = info
        .used_registers()
        .iter()
        .map(|r| r.register().full_register())
        .collect();
    let free = [
        Register::RAX,
        Register::RCX,
        Register::RDX,
        Register::RSI,
        Register::RDI,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
    ]
    .into_iter()
    .find(|r| !used.contains(r))?;
    let slot = |out: &mut Vec<u8>, operation: u8, place: u32| {
        let number = free.number() as u8;
        out.extend([0x65, 0x48 | (number >> 3) << 2, operation]);
        out.extend([0x04 | (number & 7) << 3, 0x25]);
        out.extend(place.to_le_bytes());
    };
    let mut out = Vec::new();
    slot(&mut out, 0x89, thread::scratch_slot());
    let from = match i.segment_prefix() {
        Register::GS => thread::other_slot(),
        _ => thread::pointer_slot(),
    };
    slot(&mut out, 0x8b, from);
    let mut list = Vec::new();
    let mut new = *i;
    new.set_segment_prefix(Register::None);
    let base = i.memory_base();
    if base != Register::None {
        let both = MemoryOperand::with_base_index(free, base);
        let both = if base == Register::RSP {
            MemoryOperand::with_base_index(base, free)
        } else {
            both
        };
        list.push(Instruction::with2(Code::Lea_r64_m, free, both).ok()?);
    }
    new.set_memory_base(free);
    // In 64 bits this means a displacement of 32.
    new.set_memory_displ_size(8);
    list.push(new);
    // Relative addresses are not possible with this segment, so the place does not matter.
    out.extend(moved(&list, address + out.len() as u64)?);
    slot(&mut out, 0x8b, thread::scratch_slot());
    Some(out)
}

/// Whether the instruction does the same somewhere else and lets the next one run.
fn can_move(i: &Instruction) -> bool {
    !i.is_invalid()
        && i.flow_control() == FlowControl::Next
        && i.code() != Code::Syscall
        && i.segment_prefix() != Register::FS
        && !is_other(i)
}

/// Takes instructions around the call until a jump fits. No jump may lead to the middle.
fn surround(
    list: &[Instruction],
    at: usize,
    taken: u64,
    is_target: &impl Fn(&Instruction) -> bool,
) -> Site {
    let call = list[at];
    let (mut first, mut last) = (at, at);
    let size = |first: usize, last: usize| (list[last].next_ip() - list[first].ip()) as usize;
    // Before it there is usually the number of the call: five bytes, and enough.
    while size(first, last) < JUMP && first > 0 && !is_target(&list[first]) {
        let previous = &list[first - 1];
        if !can_move(previous) || previous.ip() < taken {
            break;
        }
        first -= 1;
    }
    while size(first, last) < JUMP {
        match list.get(last + 1) {
            Some(next) if can_move(next) && !is_target(next) => last += 1,
            _ => break,
        }
    }
    if size(first, last) < JUMP {
        (first, last) = (at, at);
    }
    Site {
        before: list[first..at].to_vec(),
        call,
        after: list[at + 1..=last].to_vec(),
    }
}

/// The same instructions, to run from `address`.
fn moved(list: &[Instruction], address: u64) -> Option<Vec<u8>> {
    if list.is_empty() {
        return Some(Vec::new());
    }
    let block = InstructionBlock::new(list, address);
    let options = BlockEncoderOptions::DONT_FIX_BRANCHES;
    Some(BlockEncoder::encode(64, block, options).ok()?.code_buffer)
}

impl Plan {
    /// Room to give to the detours, if there are any.
    pub fn room(&self) -> usize {
        let is_far = |s: &&Site| direct(&s.call).is_none();
        self.sites.iter().filter(is_far).count() * DETOUR
    }

    /// Changes `code`, and returns the detours, to be put at `detours`. `None` if they are out
    /// of reach.
    pub fn apply(&self, code: &mut [u8], detours: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.room());
        for site in &self.sites {
            if let Some(new) = direct(&site.call) {
                let offset = (site.call.ip() - self.base) as usize;
                code[offset..offset + new.len()].copy_from_slice(&new);
                continue;
            }
            let start = detours + out.len() as u64;
            let is_call = site.call.code() == Code::Syscall;
            let mut site = site;
            let alone;
            let mut detour = site.detour(start);
            if detour.is_none() && is_call {
                // What is around it cannot be moved: it is not code, or not what it seems.
                alone = Site {
                    before: Vec::new(),
                    call: site.call,
                    after: Vec::new(),
                };
                site = &alone;
                detour = site.detour(start);
            }
            match detour {
                Some(detour) => out.extend(detour),
                None if is_call => return None,
                // The processor does it, as long as Windows does not forget.
                None => continue,
            }

            let offset = (site.start() - self.base) as usize;
            let size = (site.end() - site.start()) as usize;
            let place = &mut code[offset..offset + size];
            if size >= JUMP {
                place.fill(0x90);
                place[0] = 0xe9;
                place[1..JUMP].copy_from_slice(&distance(site.start() + 5, start)?);
            } else {
                place.fill(0x90);
                place[0] = 0xcc;
                let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
                traps.get_or_insert_default().insert(site.start(), start);
            }
        }
        for &pointer in &self.pointers {
            let offset = (pointer - self.base) as usize;
            // From fs:0 to gs:SLOT. The register does not change.
            code[offset] = 0x65;
            code[offset + 5..offset + 9].copy_from_slice(&thread::pointer_slot().to_le_bytes());
        }
        Some(out)
    }
}

impl Site {
    /// The code to run instead of it, from `start`. `None` if some of it cannot be there.
    fn detour(&self, start: u64) -> Option<Vec<u8>> {
        let mut out = moved(&self.before, start)?;
        if self.call.code() == Code::Syscall {
            thread::write_call(&mut out);
        } else if moves_pointer(&self.call) {
            let changes = self.call.code() == Code::Wrfsbase_r64;
            thread::write_pointer(&mut out, self.call.op0_register().number() as u8, changes);
        } else {
            out.extend(without_segment(&self.call, start + out.len() as u64)?);
        }
        out.extend(moved(&self.after, start + out.len() as u64)?);
        let end = start + out.len() as u64 + JUMP as u64;
        out.push(0xe9);
        out.extend(distance(end, self.end())?);
        Some(out)
    }
}

fn distance(from: u64, to: u64) -> Option<[u8; 4]> {
    let distance = i32::try_from(to.wrapping_sub(from).cast_signed()).ok()?;
    Some(distance.to_le_bytes())
}

/// The instruction at an address, of 32 bits or of 64.
///
/// # Safety
/// There has to be one there.
pub unsafe fn instruction_at(at: u64, is_narrow: bool) -> Instruction {
    const LONGEST: usize = 15;
    let bits = if is_narrow { 32 } else { 64 };
    let read = |size: usize| {
        // SAFETY: the instruction has at least one byte in its page, and the rest of that page is
        // there too. It is only read further if it does not end in it.
        let code = unsafe { std::slice::from_raw_parts(at as *const u8, size) };
        Decoder::with_ip(bits, code, at, DecoderOptions::NONE).decode()
    };
    let here = read(LONGEST.min(4096 - (at % 4096) as usize));
    if here.is_invalid() {
        read(LONGEST)
    } else {
        here
    }
}

/// Whether the instruction at an address uses the register of the thread, `fs`.
///
/// # Safety
/// There has to be one there.
pub unsafe fn is_with_pointer(mut at: u64) -> bool {
    loop {
        // SAFETY: as every one before is a prefix, this one is of the same instruction.
        match unsafe { *(at as *const u8) } {
            0x64 => return true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x40..=0x4f | 0x65..=0x67 | 0xf0 | 0xf2 | 0xf3 => at += 1,
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;

    fn site(code: &[u8]) -> (u64, u64) {
        let plan = plan(code, BASE, None, Vec::new).unwrap();
        (plan.sites[0].start() - BASE, plan.sites[0].end() - BASE)
    }

    #[test]
    fn many_threads_find_the_same_as_one() {
        // mov eax, 39; syscall; mov rax, fs:0; and then instructions of all sizes.
        let one = [
            0xb8, 39, 0, 0, 0, 0x0f, 5, 0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0, 0x90, 0x48, 0xb8, 1,
            2, 3, 4, 5, 6, 7, 8, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x74, 0x10,
        ];
        let code = one.repeat((5 << 20) / one.len());
        let part = 0..code.len();
        let reader = Reader {
            code: &code,
            base: BASE,
            functions: Vec::new(),
            targets: (0..code.len().div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect(),
        };
        let one = reader.read(&part, &part);
        let (calls, pointers) = reader.read_all(std::slice::from_ref(&part));
        assert!(calls.len() > 100_000 && calls == one.calls);
        assert_eq!(pointers, one.pointers);
    }

    #[test]
    fn the_number_of_the_call_moves_with_it() {
        // nop; mov eax, 39; syscall; ret
        assert_eq!(site(&[0x90, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0xc3]), (1, 8));
    }

    #[test]
    fn a_call_that_is_jumped_to_takes_what_follows() {
        // jmp +5; mov eax, 39; syscall; cmp rax, -4095; ret
        let code = [
            0xeb, 5, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0x48, 0x3d, 1, 0xf0, 0xff, 0xff, 0xc3,
        ];
        assert_eq!(site(&code), (7, 15));
    }

    #[test]
    fn without_room_it_is_a_trap() {
        // syscall; ret
        let mut code = [0x0f, 5, 0xc3];
        let plan = plan(&code, BASE, None, Vec::new).unwrap();
        plan.apply(&mut code, 0x2000).unwrap();
        assert_eq!(code, [0xcc, 0x90, 0xc3]);
        assert_eq!(trap(BASE), Some(0x2000));
    }

    #[test]
    fn what_looks_like_a_call_inside_another_instruction_stays() {
        // mov eax, 0x050f; ret
        assert!(plan(&[0xb8, 0x0f, 5, 0, 0, 0xc3], BASE, None, Vec::new).is_none());
    }

    #[test]
    fn tables_among_the_code_stay() {
        // Of the ones of AES, of the curve P-256, and a text, all in `.text` of OpenSSL.
        for table in [
            &[
                0x56, 0x64, 0x32, 0x32, 0x56, 0x74, 0x3a, 0x3a, 0x4e, 0x74, 0x3a, 0x3a, 0x4e,
            ][..],
            &[0x28, 0xaa, 0x3f, 7, 0x1f, 2, 0x0f, 5, 9, 0xe6, 0x92, 0, 0],
            &[
                0xe7, 0x65, 0x4e, 0x2e, 0x64, 9, 0x41, 0xf2, 0x1f, 0xff, 0xa2,
            ],
            b"expand 32-byte k",
            &[
                0x85, 0x86, 0x85, 0x64, 0x8b, 0x5b, 0x48, 0x54, 0x69, 0x57, 0xaa,
            ],
        ] {
            let sure = plan(table, BASE, None, Vec::new);
            assert!(sure.is_none_or(|p| p.sites.is_empty()), "{table:x?}");
        }
    }

    #[test]
    fn the_page_of_windows_is_elsewhere() {
        // test byte [0x7ffe0308], 1; call [0x7ffe1000]; mov eax, 0x7ffe0000; mov eax, 0x7ffe0001
        let mut code = [
            &[0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 1][..],
            &[0xff, 0x14, 0x25, 0x00, 0x10, 0xfe, 0x7f],
            &[0xb8, 0, 0, 0xfe, 0x7f, 0xb8, 1, 0, 0xfe, 0x7f],
        ]
        .concat();
        assert!(use_page_apart(&mut code));
        assert_eq!(code[3..7], 0x6fff_0308_u32.to_le_bytes());
        assert_eq!(code[11..15], 0x6fff_1000_u32.to_le_bytes());
        assert_eq!(code[16..20], 0x6fff_0000_u32.to_le_bytes());
        assert_eq!(code[21..25], 0x7ffe_0001_u32.to_le_bytes());
        assert!(!use_page_apart(&mut code));
    }

    #[test]
    fn only_fixed_places_of_gs_are_found() {
        // mov r11, gs:[0x58]; its name; mov eax, gs:[0x7fffffff]; movzx eax, byte gs:[0x10]
        let code = b"\x90\x65\x4c\x8b\x1c\x25\x58\0\0\0elet%\x65\x8b\x04\x25\xff\xff\xff\x7f\
            \x65\x0f\xb6\x04\x25\x10\0\0\0\x65\x48";
        assert_eq!(fixed_places(code), [1..10, 23..32]);
        // mov rax, gs:[rcx*8 + 0x1480]; and what is `lea rax, [rcx*8]` after another byte
        let code = b"\x65\x48\x8b\x04\xcd\x80\x14\0\0\x65\x48\x8d\x04\xcd\0\0\0\0";
        assert_eq!(fixed_places(code), [Range { start: 0, end: 9 }]);
    }

    #[test]
    fn names_among_the_code_stay() {
        let names = b"SharedLite\0ExLocalTimeToSystemTime\0ExMaximum\0";
        // From where `dLite` starts.
        for start in 0..12 {
            let sure = plan(&names[start..], BASE, None, Vec::new);
            assert!(sure.is_none_or(|p| p.sites.is_empty()), "{start}");
        }
        // mov rax, gs:[0x30]; mov [rsp+8], rax; ret
        let code = [
            0x65, 0x48, 0x8b, 4, 0x25, 0x30, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 8, 0xc3,
        ];
        let sure = plan(&code, BASE, None, Vec::new);
        assert_eq!(sure.map(|p| p.sites.len()), Some(1));
    }

    #[test]
    fn what_follows_a_sure_call_may_be_anything() {
        for code in [
            // Go: mov eax, 60; syscall; int 3; jmp to itself
            &[0xb8, 60, 0, 0, 0, 0x0f, 5, 0xcd, 3, 0xeb, 0xfe][..],
            // musl: mov eax, 72; syscall; test ah, 4
            &[0xb8, 72, 0, 0, 0, 0x0f, 5, 0xf6, 0xc4, 4, 0x75, 0x12],
        ] {
            assert_eq!(plan(code, BASE, None, Vec::new).unwrap().sites.len(), 1);
        }
    }

    #[test]
    fn a_function_is_read_from_its_start() {
        // A byte of a table that would take the first ones of: mov eax, 39; syscall; ret
        let code = [0xe8, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0xc3, 0, 0];
        let plan = plan(&code, BASE, None, || std::iter::once(1..9).collect()).unwrap();
        let site = &plan.sites[0];
        assert_eq!((site.start(), site.end()), (BASE + 1, BASE + 8));
    }

    #[test]
    fn addresses_relative_to_the_code_are_corrected() {
        // lea rsi, [rip+0x10]; syscall; ret
        let mut code = [0x48, 0x8d, 0x35, 0x10, 0, 0, 0, 0x0f, 5, 0xc3];
        let plan = plan(&code, BASE, None, Vec::new).unwrap();
        let out = plan.apply(&mut code, 0x5000).unwrap();
        let moved = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE).decode();
        assert_eq!(moved.memory_displacement64(), BASE + 7 + 0x10);
    }

    #[test]
    fn what_belongs_to_the_thread_goes_through_a_detour() {
        // mov rcx, fs:[-8]; add [fs:rax+0x10], ecx; ret
        let mut code = [
            0x64, 0x48, 0x8b, 0x0c, 0x25, 0xf8, 0xff, 0xff, 0xff, 0x64, 1, 0x48, 0x10, 0xc3,
        ];
        let plan = plan(&code, BASE, None, Vec::new).unwrap();
        // The second is too short, and what follows it cannot move.
        assert_eq!(plan.sites.len(), 1);
        let out = plan.apply(&mut code, 0x5000).unwrap();
        let list: Vec<_> = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE)
            .iter()
            .collect();
        assert_eq!(list.len(), 5);
        assert_eq!(list[2].memory_base(), Register::RAX);
        assert_eq!(list[2].memory_displacement64(), -8_i64 as u64);
        assert_eq!(list[2].op0_register(), Register::RCX);
        assert_eq!(list[4].near_branch64(), BASE + 9);
    }

    #[test]
    fn the_engine_knows_when_the_thread_pointer_changes() {
        // wrfsbase r9; ret
        let mut code = [0xf3, 0x49, 0x0f, 0xae, 0xd1, 0xc3];
        let plan = plan(&code, BASE, None, Vec::new).unwrap();
        let out = plan.apply(&mut code, 0x5000).unwrap();
        assert_eq!((code[0], code[5]), (0xe9, 0xc3));
        let list: Vec<_> = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE)
            .iter()
            .collect();
        assert_eq!(list.len(), 7);
        for i in &list[2..4] {
            assert_eq!(i.op0_kind(), OpKind::Memory);
            assert_eq!(i.op1_register(), Register::R9);
        }
        assert_eq!(list[5].code(), Code::Wrfsbase_r64);
        assert_eq!(list[5].op0_register(), Register::R9);
        assert_eq!(list[6].near_branch64(), BASE + 5);
    }

    #[test]
    fn the_thread_pointer_comes_from_the_other_segment() {
        // mov rax, fs:0
        let mut code = [0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0];
        plan(&code, BASE, None, Vec::new)
            .unwrap()
            .apply(&mut code, 0x5000)
            .unwrap();
        let new = Decoder::with_ip(64, &code, BASE, DecoderOptions::NONE).decode();
        assert_eq!(new.segment_prefix(), Register::GS);
        assert_eq!(new.op0_register(), Register::RAX);
    }
}
