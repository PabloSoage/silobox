//! What an instruction of 32 bits does, whichever of the two ways it was written.

/// A register, from 0 to 15.
pub type Reg = u8;

/// When an instruction is done, as the processor numbers it. The numbers are those of 64 bits too.
pub const ALWAYS: u8 = 14;

/// The stack.
pub const SP: Reg = 13;
/// Where a function goes back to.
pub const LR: Reg = 14;
/// Where the program is.
pub const PC: Reg = 15;

/// An operation with two numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Alu {
    And,
    Eor,
    Sub,
    Rsb,
    Add,
    Adc,
    Sbc,
    Rsc,
    Tst,
    Teq,
    Cmp,
    Cmn,
    Orr,
    Mov,
    Bic,
    Mvn,
    Orn,
}

impl Alu {
    /// Whether it only sets the flags.
    pub fn only_looks(self) -> bool {
        matches!(self, Self::Tst | Self::Teq | Self::Cmp | Self::Cmn)
    }

    /// Whether its flags come from its result, and the carry from the shift.
    pub fn is_logical(self) -> bool {
        !matches!(
            self,
            Self::Sub
                | Self::Rsb
                | Self::Add
                | Self::Adc
                | Self::Sbc
                | Self::Rsc
                | Self::Cmp
                | Self::Cmn
        )
    }

    /// Whether it uses the carry.
    pub fn carries(self) -> bool {
        matches!(self, Self::Adc | Self::Sbc | Self::Rsc)
    }

    /// Whether it has only the second number.
    pub fn is_alone(self) -> bool {
        matches!(self, Self::Mov | Self::Mvn)
    }
}

/// How a register is moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

/// The second number of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// A number, and the carry that it leaves, if it does.
    Number(u32, Option<bool>),
    /// A register, moved by so many bits, which may be 32.
    Reg(Reg, Shift, u8),
    /// A register moved by what another one says.
    ByReg(Reg, Shift, Reg),
    /// A register moved one bit to the right through the carry.
    Rrx(Reg),
}

/// How far from a register something is in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offset {
    /// So many bytes.
    Number(i32),
    /// What a register has, moved, and whether it is taken away.
    Reg(Value, bool),
}

/// A place in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The register where it starts.
    pub base: Reg,
    /// How far.
    pub offset: Offset,
    /// Whether that counts already for this time.
    pub before: bool,
    /// Whether the register changes to it.
    pub keeps: bool,
}

/// How many bytes of memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "clear enough")]
pub enum Size {
    Byte,
    Half,
    Word,
    Double,
}

impl Size {
    /// The logarithm.
    pub fn log(self) -> u32 {
        self as u32
    }
}

/// How two numbers of 32 bits are multiplied, besides the usual ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Times {
    /// Halves: whether the high ones, of the first and the second.
    Halves(bool, bool),
    /// The first with a half of the second, without the last 16 bits.
    WordHalf(bool),
    /// Both halves at the same time: whether those of the second are swapped, and whether the
    /// second product is taken away.
    Dual(bool, bool),
    /// The high part of the product: whether it is rounded, and taken away from the other number.
    High(bool, bool),
}

/// What is done to several parts of a register at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Parts {
    Add16,
    Asx,
    Sax,
    Sub16,
    Add8,
    Sub8,
}

/// What happens to what does not fit in a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// It is lost, and the `GE` flags tell.
    Wraps,
    /// It stays in the last number that fits.
    Stays,
    /// The result is halved.
    Halves,
}

/// Where the first of several registers goes in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Many {
    /// The register with the address.
    pub base: Reg,
    /// Which ones, a bit for each.
    pub list: u16,
    /// Whether it goes up.
    pub up: bool,
    /// Whether the address moves before each one.
    pub before: bool,
    /// Whether the register keeps the new address.
    pub keeps: bool,
}

/// An operation with floating point numbers, or with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Float {
    /// With two numbers and a result.
    Add,
    Sub,
    Mul,
    /// The product, with the other sign.
    Nmul,
    Div,
    /// The product is added to the result, rounded twice.
    Mla,
    Mls,
    Nmla,
    Nmls,
    /// The same, rounded once.
    Fma,
    Fms,
    Fnma,
    Fnms,
    MaxNum,
    MinNum,
    /// With one.
    Mov,
    Abs,
    Neg,
    Sqrt,
    /// To an integer that is also a float: the way is the number of the bits 23 and 22 of the control
    /// register, 4 for the way of a tie away from zero, 5 for the one there is, and 6 for the same
    /// telling whether it is exact.
    Round(u8),
}

/// What an instruction does. The registers go in the order in which they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Op {
    /// An operation, its flags, its result, and its two numbers.
    Data(Alu, bool, Reg, Reg, Value),
    /// The high half of a register.
    MovTop(Reg, u16),
    /// `d = a ± n * m`, and whether it is taken away.
    Mul {
        flags: bool,
        d: Reg,
        n: Reg,
        m: Reg,
        a: Option<Reg>,
        minus: bool,
    },
    /// `high:low = n * m`, or added to that.
    MulLong {
        flags: bool,
        signed: bool,
        adds: bool,
        low: Reg,
        high: Reg,
        n: Reg,
        m: Reg,
    },
    /// `high:low = n * m + high + low`.
    Umaal(Reg, Reg, Reg, Reg),
    /// Others of 32 bits: `d = a + n * m`.
    MulPart(Times, Reg, Reg, Reg, Option<Reg>),
    /// Others added to `high:low`: how, `low`, `high`, `n` and `m`.
    MulPartLong(Times, Reg, Reg, Reg, Reg),
    /// `d = n / m`, with a sign or not.
    Div(bool, Reg, Reg, Reg),
    /// With a sign, to so many bits: `d`, the bits, and what.
    Sat(bool, Reg, u8, Value),
    /// The same for two halves.
    Sat16(bool, Reg, u8, Reg),
    /// `d = m ± n`, where it stays in what fits, and whether `n` is doubled first.
    Qadd {
        d: Reg,
        m: Reg,
        n: Reg,
        minus: bool,
        doubles: bool,
    },
    /// Several parts, with a sign or not.
    Parallel(Parts, bool, Over, Reg, Reg, Reg),
    Sel(Reg, Reg, Reg),
    /// The sum of the differences of the bytes, and what is added.
    Usad(Reg, Reg, Reg, Option<Reg>),
    /// `d = n + m`, with only so many bits of `m`, moved to the right in a circle.
    Extend {
        signed: bool,
        size: Size,
        /// Two bytes, each one to a half.
        two: bool,
        d: Reg,
        n: Option<Reg>,
        m: Reg,
        turn: u8,
    },
    /// Half of `n` and half of the other. `true` for the high one of `n`.
    Pkh(bool, Reg, Reg, Value),
    Rev(Reg, Reg),
    Rev16(Reg, Reg),
    Revsh(Reg, Reg),
    Rbit(Reg, Reg),
    Clz(Reg, Reg),
    /// Puts bits in a register, from another or zeros: the first one, and how many.
    Bfi(Reg, Option<Reg>, u8, u8),
    /// Takes them, with a sign or not.
    Bfx(bool, Reg, Reg, u8, u8),
    /// Reads, with a sign or not.
    Load(Size, bool, Reg, Place),
    Store(Size, Reg, Place),
    LoadTwo(Reg, Reg, Place),
    StoreTwo(Reg, Reg, Place),
    LoadMany(Many),
    StoreMany(Many),
    /// Reads to write later, if nobody else has: whether nothing goes before, the registers and the
    /// address.
    LoadAlone(Size, bool, Reg, Reg, Reg, u32),
    /// Whether it was done, and the rest as above.
    StoreAlone(Size, bool, Reg, Reg, Reg, Reg, u32),
    /// Forgets the one above.
    Clear,
    /// Nothing goes before it.
    LoadFirst(Size, Reg, Reg),
    /// Nothing goes after it.
    StoreLast(Size, Reg, Reg),
    /// Changes what is in memory: a byte or a word, `t`, `t2` and `n`.
    Swap(bool, Reg, Reg, Reg),
    /// To an address, which has the last bit if there is Thumb.
    Jump(u32),
    Call(u32),
    /// To what a register has, and whether it is a call.
    JumpTo(Reg, bool),
    /// If a register is zero, or if it is not.
    JumpIf(bool, Reg, u32),
    /// To one of a table of bytes, or of halves, twice as far as it says.
    Table(bool, Reg, Reg),
    System(u32),
    Break,
    /// Nobody has given it a meaning, or it is not for programs.
    Bad,
    /// To a register, all the flags.
    Mrs(Reg),
    /// From a value: the ones of numbers, and `GE`.
    Msr(bool, bool, Value),
    /// The address of what belongs to the thread: the one that it can write, or not.
    Tls(bool, Reg),
    SetTls(Reg),
    /// All that is before goes before all that is after. `true` for the code.
    Barrier(bool),
    /// Lets others go on.
    Yield,
    Nothing,

    /// With `double` or not: how, `d`, `n` and `m`.
    Float(Float, bool, u8, u8, u8),
    /// A number to a register: its bits.
    FloatNumber(bool, u8, u64),
    /// Compares two, or one with zero. Whether not a number is always a mistake.
    FloatCompare(bool, bool, u8, Option<u8>),
    /// If the condition holds, `n`, and if not `m`.
    FloatSelect(u8, bool, u8, u8, u8),
    /// The flags of the last comparison to those of integers.
    FloatFlags,
    /// The control register, from or to one.
    GetControl(Reg),
    SetControl(Reg),
    /// Others of the processor, that say which one it is.
    GetFloatName(Reg, u8),
    /// Between the two sizes: whether from the double, `d` and `m`.
    FloatResize(bool, u8, u8),
    /// From or to half a word of a single: whether to it, whether the high one, double, `d` and `m`.
    FloatHalf {
        to: bool,
        top: bool,
        double: bool,
        d: u8,
        m: u8,
    },
    /// To an integer in a single register: with a sign, how (as in [`Float::Round`], 3 is to zero),
    /// double, `d` and `m`.
    FloatToInt(bool, u8, bool, u8, u8),
    /// The opposite.
    IntToFloat(bool, bool, u8, u8),
    /// The same with a point in the middle: whether to a float, with a sign, double, whether it is of
    /// 32 bits, the bits after the point and the register.
    Fixed {
        to_float: bool,
        signed: bool,
        double: bool,
        is_word: bool,
        bits: u8,
        d: u8,
    },
    /// Between a register and a single one. `true` to the second.
    FloatMove(bool, u8, Reg),
    /// Between two registers and two singles, or a double.
    FloatMoveTwo {
        to: bool,
        double: bool,
        m: u8,
        t: Reg,
        t2: Reg,
    },
    /// Between a register and a part of a double: which part.
    PartFrom(Size, bool, Reg, u8, u8),
    PartTo(Size, u8, u8, Reg),
    /// All the parts of a double, or of two, from a register.
    DupReg(Size, bool, u8, Reg),
    FloatLoad(bool, u8, Place),
    FloatStore(bool, u8, Place),
    /// Several, one after another: whether it writes, whether they are double, the first one, and how
    /// many. The place is where they start, and how far the base ends.
    FloatMany {
        writes: bool,
        double: bool,
        first: u8,
        count: u8,
        base: Reg,
        start: i32,
        end: Option<i32>,
    },

    /// Three vectors: the instruction of 64 bits, whether they are of 16 bytes, and the registers.
    Same(Same),
    /// By a part of another.
    ByPart {
        code: u32,
        quad: bool,
        wide: bool,
        size: u8,
        d: u8,
        n: u8,
        m: u8,
        part: u8,
    },
    /// One is wider than the others.
    Wide {
        code: u32,
        size: u8,
        how: Wide,
        d: u8,
        n: u8,
        m: u8,
    },
    /// With a number of bits: the instruction, with that in it.
    VectorShift {
        code: u32,
        quad: bool,
        how: Wide,
        d: u8,
        m: u8,
    },
    /// A vector to another.
    One {
        code: u32,
        quad: bool,
        how: Wide,
        /// Whether what it had counts.
        adds: bool,
        d: u8,
        m: u8,
    },
    /// Two change with each other.
    Two(Two, u8, bool, u8, u8),
    /// The same number in all the parts: how it is put, and its bits.
    VectorNumber(Put, bool, u8, u64),
    /// A piece of two, one after the other, from a byte on.
    Ext(bool, u8, u8, u8, u8),
    /// What a table has in each place: whether the others stay, how many registers it has, and `d`,
    /// `n` and `m`.
    Lookup(bool, u8, u8, u8, u8),
    /// All the parts from one: its size, its place, and `d` and `m`.
    DupPart(Size, u8, bool, u8, u8),
    /// Parts of several registers, one of each at a time.
    VectorMemory(VectorMemory),
}

/// Which registers of an operation are of 16 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wide {
    /// All, or none.
    Same,
    /// Only the result.
    Result,
    /// The result and the first one.
    First,
    /// Only what it uses.
    Uses,
}

/// Three vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Same {
    /// The one of 64 bits, without registers.
    pub code: u32,
    /// If it needs two: this one goes first, to another register, and then the other with that and
    /// the result.
    pub first: Option<u32>,
    /// Whether what the result had counts.
    pub adds: bool,
    /// Whether they are of 16 bytes.
    pub quad: bool,
    /// Whether a part of the result only depends on the same part of the others.
    pub is_apart: bool,
    /// The registers.
    pub d: u8,
    /// The first.
    pub n: u8,
    /// The second.
    pub m: u8,
}

/// Two registers that change with each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
pub enum Two {
    Swap,
    Trn,
    Uzp,
    Zip,
}

/// What is done with a number and what a vector had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "clear enough")]
pub enum Put {
    Whole,
    Or,
    Clear,
}

/// How vectors go from memory, or to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorMemory {
    /// Whether it writes.
    pub writes: bool,
    /// How many registers each thing goes over: from 1 to 4.
    pub each: u8,
    /// Which parts.
    pub what: What,
    /// The logarithm of the size of a part.
    pub size: u8,
    /// The first register, and how far the next is.
    pub first: u8,
    /// See above.
    pub step: u8,
    /// The address.
    pub base: Reg,
    /// 15 for no change of it, 13 for the size of all, and if not a register that is added.
    pub adds: Reg,
}

/// Which parts of the registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// All of them, so many times.
    Whole(u8),
    /// One.
    One(u8),
    /// All of them from only one, in one register or in two.
    All(bool),
}

/// An instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    /// Where it is.
    pub at: u32,
    /// How many bytes it has.
    pub size: u8,
    /// When it is done.
    pub when: u8,
    /// What it does.
    pub op: Op,
}
