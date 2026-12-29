//! Listens to what Windows itself says that programs do (Event Tracing for Windows).
//!
//! Nothing is put in the program that is looked at, nor is it stopped: the kernel and the drivers
//! write these events for whoever asks for them, and only an administrator can.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS,
    EVENT_CONTROL_CODE_CAPTURE_STATE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_ENABLE_PROPERTY_STACK_TRACE, EVENT_HEADER_EXT_TYPE_STACK_TRACE32,
    EVENT_HEADER_EXT_TYPE_STACK_TRACE64, EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_PROPERTY_INFO,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, EnableTraceEx2, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace, PropertyParamCount, PropertyParamLength, PropertyStruct, QueryAllTracesW,
    StartTraceW, TDH_INTYPE_ANSISTRING, TDH_INTYPE_BINARY, TDH_INTYPE_BOOLEAN, TDH_INTYPE_FILETIME,
    TDH_INTYPE_FLOAT, TDH_INTYPE_GUID, TDH_INTYPE_HEXINT32, TDH_INTYPE_HEXINT64, TDH_INTYPE_INT8,
    TDH_INTYPE_INT16, TDH_INTYPE_INT32, TDH_INTYPE_INT64, TDH_INTYPE_POINTER, TDH_INTYPE_SID,
    TDH_INTYPE_SIZET, TDH_INTYPE_SYSTEMTIME, TDH_INTYPE_UINT8, TDH_INTYPE_UINT16,
    TDH_INTYPE_UINT32, TDH_INTYPE_UINT64, TDH_INTYPE_UNICODESTRING, TDH_INTYPE_WBEMSID,
    TRACE_EVENT_INFO, TRACE_LEVEL_VERBOSE, TdhGetEventInformation, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use crate::types::Error;
use crate::win::wide;

/// How the names of the sessions start. Any administrator can list them, and there are always some with
/// names like these: one that said whose it is would tell a program that it is looked at. What follows
/// is which of them it is, and the process that made it.
const OURS: &str = "{7c1f3e52-9a64-4d0b-b3c8-";
/// More than what there can be at once.
const MOST_SESSIONS: usize = 128;

/// Of what `ProcessTrace` gives its events: they are given one at a time.
type Told = dyn FnMut(&Event) + Send;

/// Somebody that writes events.
#[derive(Clone, Copy)]
pub struct Source {
    /// Its identifier.
    pub id: u128,
    /// Which of its events, or 0 for all.
    pub which: u64,
    /// Whether they come with the calls of the program that led to them.
    pub with_calls: bool,
    /// Whether it is asked to say first what there is already.
    pub at_first: bool,
}

/// What is in a field of an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A number, or where something is.
    Number(u64),
    /// Text.
    Text(String),
    /// Anything else.
    Bytes(Vec<u8>),
}

/// Something that happened.
pub struct Event {
    /// Who tells it.
    pub source: u128,
    /// Which of its events it is.
    pub id: u16,
    /// Which form of it.
    pub version: u8,
    /// For the old events of the kernel, which have no `id`.
    pub kind: u8,
    /// The process that was running.
    pub process: u32,
    /// The thread that was running.
    pub thread: u32,
    /// In tenths of a microsecond since 1601.
    pub time: u64,
    /// What led to it, the last call first. Those above `1 << 63` are of the kernel.
    pub calls: Vec<u64>,
    shape: Arc<Shape>,
    values: Vec<Value>,
    /// What is in it as it came.
    pub raw: Vec<u8>,
}

impl Event {
    /// One that nobody has told, to try who takes them.
    pub fn made(source: u128, id: u16, process: u32, fields: &[(&str, Value)]) -> Self {
        let field = |name: &str| Field {
            name: name.into(),
            kind: 0,
            size: Size::Is(0),
            count: Size::Is(1),
        };
        Self {
            source,
            id,
            version: 0,
            kind: id as u8,
            process,
            thread: 0,
            time: 0,
            calls: Vec::new(),
            shape: Arc::new(Shape(fields.iter().map(|(name, _)| field(name)).collect())),
            values: fields.iter().map(|(_, value)| value.clone()).collect(),
            raw: Vec::new(),
        }
    }

    /// What a field has.
    pub fn get(&self, name: &str) -> Option<&Value> {
        let at = self.shape.0.iter().position(|field| field.name == name)?;
        self.values.get(at)
    }

    /// The same, if it is a number.
    pub fn number(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            Value::Number(number) => Some(*number),
            _ => None,
        }
    }

    /// The same, if it is text.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The same, if it is something else.
    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        match self.get(name)? {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// All of them.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Value)> {
        let names = self.shape.0.iter().map(|field| field.name.as_str());
        names.zip(&self.values)
    }
}

/// How long something is: so much, or what another field says.
#[derive(Clone, Copy)]
enum Size {
    Is(usize),
    In(usize),
}

struct Field {
    name: String,
    kind: i32,
    size: Size,
    count: Size,
}

/// The fields of a kind of event, up to the first one that is not understood.
struct Shape(Vec<Field>);

/// Events that are being listened to, until dropped.
pub struct Trace {
    session: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
    reading: Option<(PROCESSTRACE_HANDLE, JoinHandle<()>)>,
}

/// Where a session is described, with room for its name after it.
#[repr(C)]
struct Properties {
    is: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

fn properties() -> Properties {
    let mut all = Properties {
        is: EVENT_TRACE_PROPERTIES::default(),
        name: [0; 128],
    };
    all.is.Wnode.BufferSize = size_of::<Properties>() as u32;
    all.is.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    all
}

fn check(call: &str, code: u32) -> Result<(), Error> {
    if code == ERROR_SUCCESS {
        return Ok(());
    }
    Err(Error::Windows {
        call: call.into(),
        source: io::Error::from_raw_os_error(code as i32),
    })
}

/// Ends a session by its name, if there is one.
fn stop(name: &[u16]) {
    let mut asked = properties();
    // SAFETY: the name ends in zero, and the properties have the size that they say.
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            name.as_ptr(),
            &raw mut asked.is,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

fn name_of(which: u16, process: u32) -> String {
    format!("{OURS}{which:04x}{process:08x}}}")
}

/// The process that made a session, if it is one of these.
fn made_by(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(OURS)?.strip_suffix('}')?;
    u32::from_str_radix(rest.get(4..)?, 16).ok()
}

/// Ends the sessions of those that were killed before ending them: they outlive whoever made them, and
/// Windows only has room for a few.
pub fn end_left(is_alive: impl Fn(u32) -> bool) {
    let mut all: Vec<_> = (0..MOST_SESSIONS).map(|_| properties()).collect();
    let mut places: Vec<_> = all.iter_mut().map(|one| &raw mut one.is).collect();
    let mut count = 0;
    // SAFETY: each place has the size that it says, and there are as many as it is told.
    let code =
        unsafe { QueryAllTracesW(places.as_mut_ptr(), MOST_SESSIONS as u32, &raw mut count) };
    if code != ERROR_SUCCESS {
        return;
    }
    for one in all.iter().take(count as usize) {
        let ends = one.name.iter().position(|c| *c == 0).unwrap_or(0);
        let name = String::from_utf16_lossy(&one.name[..ends]);
        if made_by(&name).is_some_and(|process| !is_alive(process)) {
            stop(&wide(name));
        }
    }
}

struct Reader {
    told: Box<Told>,
    shapes: HashMap<(u128, u16, u8, u8), Arc<Shape>>,
}

impl Trace {
    /// Starts to listen. `told` gets each event, in another thread. `of_kernel` is for the sources
    /// that are of the kernel itself. Each one that a process has is another `which`.
    pub fn start(
        which: u16,
        sources: &[Source],
        of_kernel: bool,
        told: impl FnMut(&Event) + Send + 'static,
    ) -> Result<Self, Error> {
        let name = wide(name_of(which, std::process::id()));
        // It outlives whoever made it, if that one was killed.
        stop(&name);
        let mut asked = properties();
        asked.is.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // The clock of the system: the same one that everything else is written with.
        asked.is.Wnode.ClientContext = 2;
        asked.is.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        if of_kernel {
            asked.is.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
        }
        asked.is.BufferSize = 512;
        asked.is.MinimumBuffers = 32;
        asked.is.MaximumBuffers = 256;
        asked.is.FlushTimer = 1;
        let mut session = CONTROLTRACE_HANDLE::default();
        // SAFETY: as in `stop`, and `session` gets a number.
        let code = unsafe { StartTraceW(&mut session, name.as_ptr(), &raw mut asked.is) };
        check("StartTraceW", code)?;
        let mut trace = Self {
            session,
            name,
            reading: None,
        };
        let reader = Box::new(Mutex::new(Reader {
            told: Box::new(told),
            shapes: HashMap::new(),
        }));
        let mut from = EVENT_TRACE_LOGFILEW {
            LoggerName: trace.name.as_mut_ptr(),
            Context: (&raw const *reader).cast_mut().cast(),
            ..Default::default()
        };
        from.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        from.Anonymous2.EventRecordCallback = Some(comes);
        // SAFETY: the name and the callback are good, and the reader lives in the thread that reads.
        let handle = unsafe { OpenTraceW(&mut from) };
        if handle.Value == u64::MAX {
            return Err(Error::Windows {
                call: "OpenTraceW".into(),
                source: io::Error::last_os_error(),
            });
        }
        let thread = std::thread::Builder::new()
            .name("trace".into())
            .spawn(move || {
                let _reader = reader;
                // SAFETY: a handle that was just opened; it returns when it is closed.
                unsafe { ProcessTrace(&handle, 1, null(), null()) };
            })?;
        trace.reading = Some((handle, thread));
        for source in sources {
            trace.listen(source)?;
        }
        Ok(trace)
    }

    fn listen(&self, source: &Source) -> Result<(), Error> {
        let parameters = ENABLE_TRACE_PARAMETERS {
            Version: 2,
            EnableProperty: if source.with_calls {
                EVENT_ENABLE_PROPERTY_STACK_TRACE
            } else {
                0
            },
            ..Default::default()
        };
        let id = GUID::from_u128(source.id);
        let ask = |code| {
            // SAFETY: a session that lives, and what it is asked with lives for the call.
            unsafe {
                EnableTraceEx2(
                    self.session,
                    &id,
                    code,
                    TRACE_LEVEL_VERBOSE as u8,
                    source.which,
                    0,
                    0,
                    &parameters,
                )
            }
        };
        check(
            &format!("EnableTraceEx2 {:x}", source.id),
            ask(EVENT_CONTROL_CODE_ENABLE_PROVIDER),
        )?;
        if source.at_first {
            // Those that have nothing to say refuse it.
            ask(EVENT_CONTROL_CODE_CAPTURE_STATE);
        }
        Ok(())
    }

    /// Whether somebody else has ended it, so nothing more is told.
    pub fn is_over(&self) -> bool {
        self.reading.as_ref().is_some_and(|r| r.1.is_finished())
    }

    /// Ends when all that was told until now has been given. Says how many were lost.
    pub fn finish(mut self) -> u32 {
        self.end()
    }

    fn end(&mut self) -> u32 {
        let mut asked = properties();
        // SAFETY: as in `stop`.
        unsafe {
            ControlTraceW(
                self.session,
                null(),
                &raw mut asked.is,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if let Some((handle, thread)) = self.reading.take() {
            // With the session ended, the thread reads what is left and returns.
            let _ = thread.join();
            // SAFETY: it was opened here, and nobody uses it any more.
            unsafe { CloseTrace(handle) };
        }
        asked.is.EventsLost + asked.is.RealTimeBuffersLost
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if self.reading.is_some() {
            self.end();
        } else {
            stop(&self.name);
        }
    }
}

unsafe extern "system" fn comes(record: *mut EVENT_RECORD) {
    // SAFETY: Windows gives a whole event, with what was put in `Context`, which the thread that
    // calls keeps alive.
    let (record, reader) = unsafe {
        let record = &*record;
        (record, &*record.UserContext.cast::<Mutex<Reader>>())
    };
    // Going through Windows is not possible.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut reader = reader.lock().unwrap_or_else(PoisonError::into_inner);
        let event = read(record, &mut reader.shapes);
        (reader.told)(&event);
    }));
}

fn number(id: &GUID) -> u128 {
    let head =
        (u128::from(id.data1) << 96) | (u128::from(id.data2) << 80) | (u128::from(id.data3) << 64);
    head | u128::from(u64::from_be_bytes(id.data4))
}

fn read(record: &EVENT_RECORD, shapes: &mut HashMap<(u128, u16, u8, u8), Arc<Shape>>) -> Event {
    let header = &record.EventHeader;
    let is = &header.EventDescriptor;
    let source = number(&header.ProviderId);
    let raw = match record.UserDataLength {
        0 => &[][..],
        // SAFETY: Windows gives so many bytes.
        size => unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), size.into()) },
    };
    let shape = shapes
        .entry((source, is.Id, is.Version, is.Opcode))
        .or_insert_with(|| Arc::new(Shape(fields(record).unwrap_or_default())));
    let pointer = if u32::from(header.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    };
    Event {
        source,
        id: is.Id,
        version: is.Version,
        kind: is.Opcode,
        process: header.ProcessId,
        thread: header.ThreadId,
        time: header.TimeStamp as u64,
        calls: calls(record),
        values: values(&shape.0, raw, pointer),
        shape: Arc::clone(shape),
        raw: raw.to_vec(),
    }
}

fn calls(record: &EVENT_RECORD) -> Vec<u64> {
    let mut all = Vec::new();
    for at in 0..record.ExtendedDataCount {
        // SAFETY: there are so many of them.
        let item = unsafe { &*record.ExtendedData.add(at.into()) };
        // After a number that joins the two halves of a stack, which come apart if the program was
        // stopped in between.
        let size = usize::from(item.DataSize).saturating_sub(8);
        let from = (item.DataPtr + 8) as *const c_void;
        match u32::from(item.ExtType) {
            EVENT_HEADER_EXT_TYPE_STACK_TRACE64 => {
                let from = from.cast::<u64>();
                // SAFETY: Windows gives so many bytes, whatever their place is.
                all.extend((0..size / 8).map(|at| unsafe { from.add(at).read_unaligned() }));
            }
            EVENT_HEADER_EXT_TYPE_STACK_TRACE32 => {
                let from = from.cast::<u32>();
                // SAFETY: as above.
                all.extend(
                    (0..size / 4).map(|at| u64::from(unsafe { from.add(at).read_unaligned() })),
                );
            }
            _ => {}
        }
    }
    all
}

/// Asks Windows what is in a kind of event.
fn fields(record: &EVENT_RECORD) -> Option<Vec<Field>> {
    let mut size = 0;
    // SAFETY: with no room it only says how much it needs.
    let code = unsafe { TdhGetEventInformation(record, 0, null(), null_mut(), &mut size) };
    if code != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    // Aligned as what goes in it.
    let mut room = vec![0_u64; (size as usize).div_ceil(8)];
    let info = room.as_mut_ptr().cast::<TRACE_EVENT_INFO>();
    // SAFETY: there is all the room that it asked for.
    if unsafe { TdhGetEventInformation(record, 0, null(), info, &mut size) } != ERROR_SUCCESS {
        return None;
    }
    let text = |offset: u32| {
        let from = room.as_ptr().cast::<u8>().wrapping_add(offset as usize);
        let units = (0..(size.saturating_sub(offset) / 2) as usize)
            // SAFETY: not beyond the end of what there is.
            .map(|at| unsafe { from.cast::<u16>().add(at).read_unaligned() });
        String::from_utf16_lossy(&units.take_while(|unit| *unit != 0).collect::<Vec<_>>())
    };
    // SAFETY: Windows filled it, with so many properties at its end.
    let (properties, top) = unsafe {
        let count = (*info).PropertyCount as usize;
        let from = (&raw const (*info).EventPropertyInfoArray).cast::<EVENT_PROPERTY_INFO>();
        (
            std::slice::from_raw_parts(from, count),
            (*info).TopLevelPropertyCount as usize,
        )
    };
    // The members of what has parts are after all the others, and go in its place.
    let mut order = Vec::new();
    for (at, property) in properties.iter().enumerate().take(top) {
        if property.Flags & PropertyStruct == 0 {
            order.push(at);
            continue;
        }
        // SAFETY: the flag says which one it is, and the count is a plain number.
        let (parts, count) = unsafe { (property.Anonymous1.structType, property.Anonymous2.count) };
        let first = usize::from(parts.StructStartIndex);
        let last = first + usize::from(parts.NumOfStructMembers);
        // Those that are many are not read, nor what is after them.
        if property.Flags & PropertyParamCount != 0 || count > 1 || last > properties.len() {
            break;
        }
        order.extend(first..last);
    }
    let mut all = Vec::new();
    for &at in &order {
        let property = &properties[at];
        if property.Flags & PropertyStruct != 0 {
            break;
        }
        // SAFETY: all of these are plain numbers in the same place.
        let (kind, size, count) = unsafe {
            (
                property.Anonymous1.nonStructType.InType,
                property.Anonymous3.length,
                property.Anonymous2.count,
            )
        };
        let of = |other, value: u16| {
            if property.Flags & other == 0 {
                return Some(Size::Is(value.into()));
            }
            let place = order.iter().position(|at| *at == usize::from(value))?;
            Some(Size::In(place))
        };
        let (Some(size), Some(count)) =
            (of(PropertyParamLength, size), of(PropertyParamCount, count))
        else {
            break;
        };
        all.push(Field {
            name: text(property.NameOffset),
            kind: kind.into(),
            size,
            count,
        });
    }
    Some(all)
}

/// Reads the fields one after another, until something does not fit.
fn values(fields: &[Field], raw: &[u8], pointer: usize) -> Vec<Value> {
    let mut all: Vec<Value> = Vec::with_capacity(fields.len());
    let mut left = raw;
    for field in fields {
        let real = |size: Size| match size {
            Size::Is(size) => Some(size),
            Size::In(at) => match all.get(at) {
                Some(Value::Number(size)) => usize::try_from(*size).ok(),
                _ => None,
            },
        };
        let (Some(size), Some(count)) = (real(field.size), real(field.count)) else {
            break;
        };
        let given = matches!(field.size, Size::In(_)) || size != 0;
        let is_list = count != 1 || matches!(field.count, Size::In(_));
        if is_list && count == 0 {
            all.push(Value::Bytes(Vec::new()));
            continue;
        }
        let Some((value, used)) = value(field.kind, given.then_some(size), left, pointer) else {
            break;
        };
        // Of a list of things of a fixed size, its bytes.
        if is_list {
            let Some((bytes, rest)) = left.split_at_checked(used * count) else {
                break;
            };
            all.push(Value::Bytes(bytes.to_vec()));
            left = rest;
            continue;
        }
        all.push(value);
        left = &left[used..];
    }
    all
}

/// A value at the start of some bytes, and how many it takes.
fn value(kind: i32, size: Option<usize>, from: &[u8], pointer: usize) -> Option<(Value, usize)> {
    let plain = |size: usize| {
        let mut bytes = [0; 8];
        bytes[..size].copy_from_slice(from.get(..size)?);
        Some((Value::Number(u64::from_le_bytes(bytes)), size))
    };
    let bytes = |size: usize| Some((Value::Bytes(from.get(..size)?.to_vec()), size));
    match kind {
        TDH_INTYPE_INT8 | TDH_INTYPE_UINT8 => plain(1),
        TDH_INTYPE_INT16 | TDH_INTYPE_UINT16 => plain(2),
        TDH_INTYPE_INT32 | TDH_INTYPE_UINT32 | TDH_INTYPE_HEXINT32 | TDH_INTYPE_BOOLEAN
        | TDH_INTYPE_FLOAT => plain(4),
        TDH_INTYPE_INT64 | TDH_INTYPE_UINT64 | TDH_INTYPE_HEXINT64 | TDH_INTYPE_FILETIME => {
            plain(8)
        }
        TDH_INTYPE_POINTER | TDH_INTYPE_SIZET => plain(pointer),
        TDH_INTYPE_GUID | TDH_INTYPE_SYSTEMTIME => bytes(16),
        TDH_INTYPE_SID => bytes(8 + 4 * usize::from(*from.get(1)?)),
        // Of the old events of the kernel: two pointers, and then it. Or a zero, if there is none.
        TDH_INTYPE_WBEMSID => match from.first_chunk::<4>()? {
            [0, 0, 0, 0] => bytes(4),
            _ => bytes(2 * pointer + 8 + 4 * usize::from(*from.get(2 * pointer + 1)?)),
        },
        TDH_INTYPE_BINARY => bytes(size?),
        TDH_INTYPE_UNICODESTRING => {
            let units = from
                .as_chunks::<2>()
                .0
                .iter()
                .map(|two| u16::from_le_bytes(*two));
            let text: Vec<_> = match size {
                Some(size) => units.take(size).collect(),
                None => units.take_while(|unit| *unit != 0).collect(),
            };
            let used = size.unwrap_or(text.len() + 1) * 2;
            let text = String::from_utf16_lossy(&text);
            let text = text.trim_end_matches('\0').to_owned();
            // The last one may have no zero at its end.
            Some((Value::Text(text), used.min(from.len())))
        }
        TDH_INTYPE_ANSISTRING => {
            let text = match size {
                Some(size) => from.get(..size)?,
                None => from.split(|byte| *byte == 0).next()?,
            };
            let used = size.unwrap_or(text.len() + 1).min(from.len());
            let text = String::from_utf8_lossy(text);
            Some((Value::Text(text.trim_end_matches('\0').to_owned()), used))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, kind: i32, size: Size) -> Field {
        Field {
            name: name.into(),
            kind,
            size,
            count: Size::Is(1),
        }
    }

    #[test]
    fn fields_are_read_one_after_another() {
        let fields = [
            field("size", TDH_INTYPE_UINT16, Size::Is(2)),
            field("bytes", TDH_INTYPE_BINARY, Size::In(0)),
            field("name", TDH_INTYPE_UNICODESTRING, Size::Is(0)),
            field("at", TDH_INTYPE_POINTER, Size::Is(8)),
            field("more", TDH_INTYPE_UINT32, Size::Is(4)),
        ];
        let raw = [3, 0, 7, 8, 9, b'h', 0, b'i', 0, 0, 0, 5, 0, 0, 0];
        let expected = [
            Value::Number(3),
            Value::Bytes(vec![7, 8, 9]),
            Value::Text("hi".into()),
            Value::Number(5),
        ];
        // The last one is not there: what there is before is still good.
        assert_eq!(values(&fields, &raw, 4), expected);
        // Who started a program, before what it was started with.
        let old = [
            field("who", TDH_INTYPE_WBEMSID, Size::Is(0)),
            field("line", TDH_INTYPE_UNICODESTRING, Size::Is(0)),
        ];
        let mut raw = vec![1; 16];
        raw.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, b'a', 0, 0, 0]);
        let line = |raw: &[u8]| values(&old, raw, 8).pop();
        assert_eq!(line(&raw), Some(Value::Text("a".into())));
        assert_eq!(line(&[0, 0, 0, 0, b'b', 0]), Some(Value::Text("b".into())));
        // A size that lies does not reach beyond the end.
        assert_eq!(values(&fields, &[200, 0, 1], 8), [Value::Number(200)]);
    }

    #[test]
    fn the_number_of_a_source_is_that_of_its_name() {
        let id = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;
        assert_eq!(number(&GUID::from_u128(id)), id);
    }
}
