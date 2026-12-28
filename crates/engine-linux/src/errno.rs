//! Linux error numbers.

/// A Linux error number. Five are only for this engine: `WAIT`, when a call has to be tried again
/// after something changes; `PIPE_QUIET`, for `PIPE` without its signal; `REFRESH`, when something
/// in `/proc` has to be made first; `HOST`, when the disk of Windows
/// has to be asked first; and `ELSEWHERE`, for the memory of a process as a file.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Errno(pub i32);

macro_rules! numbers {
    ($($name:ident = $number:literal),* $(,)?) => {
        #[allow(dead_code, reason = "the list is the one of Linux")]
        impl Errno {
            $(pub const $name: Self = Self($number);)*
        }
        impl std::fmt::Debug for Errno {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match *self {
                    $(Self::$name => f.write_str(stringify!($name)),)*
                    Self(number) => write!(f, "error {number}"),
                }
            }
        }
    };
}

numbers! {
    PERM = 1, NOENT = 2, SRCH = 3, INTR = 4, IO = 5, TOOBIG = 7, NOEXEC = 8, BADF = 9, CHILD = 10,
    AGAIN = 11, NOMEM = 12, ACCES = 13, FAULT = 14, BUSY = 16, EXIST = 17, XDEV = 18, NODEV = 19, NOTDIR = 20,
    ISDIR = 21, INVAL = 22, MFILE = 24, NOTTY = 25, FBIG = 27, NOSPC = 28, SPIPE = 29, ROFS = 30, PIPE = 32,
    DOM = 33, RANGE = 34, DEADLK = 35, WAIT = 512, NAMETOOLONG = 36, NOSYS = 38, NOTEMPTY = 39, LOOP = 40, OVERFLOW = 75, NXIO = 6, NODATA = 61, NOMSG = 42, IDRM = 43, REFRESH = 515, HOST = 516, NOTSOCK = 88, DESTADDRREQ = 89, MSGSIZE = 90, PROTOTYPE = 91, NOPROTOOPT = 92, PROTONOSUPPORT = 93, SOCKTNOSUPPORT = 94, OPNOTSUPP = 95, AFNOSUPPORT = 97, ADDRINUSE = 98, ADDRNOTAVAIL = 99, NETUNREACH = 101, CONNRESET = 104, ISCONN = 106, NOTCONN = 107, TIMEDOUT = 110, CONNREFUSED = 111, HOSTUNREACH = 113, ALREADY = 114, INPROGRESS = 115, PIPE_QUIET = 514, TOO_LONG = 517, ELSEWHERE = 518,
}

impl From<std::io::Error> for Errno {
    fn from(error: std::io::Error) -> Self {
        use std::io::ErrorKind as Kind;
        match error.kind() {
            Kind::NotFound => Self::NOENT,
            Kind::PermissionDenied => Self::ACCES,
            Kind::BrokenPipe => Self::PIPE,
            Kind::Interrupted => Self::INTR,
            Kind::WouldBlock => Self::AGAIN,
            Kind::OutOfMemory => Self::NOMEM,
            _ => Self::IO,
        }
    }
}
