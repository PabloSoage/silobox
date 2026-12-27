//! How quick code is translated: `quick FILE OFFSET SIZE ADDRESS TIMES`, of the code that is there. An
//! odd address is of Thumb.

use silobox_arm::emit::{self, MOST, Piece, Stubs};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let number = |i: usize| u32::from_str_radix(&args[i], 16).expect("a number");
    let file = std::fs::read(&args[1]).expect("a file");
    let (offset, size, start) = (number(2) as usize, number(3), number(4));
    let base = start & !1;
    let text = &file[offset..offset + size as usize];
    let fetch = |at: u32| {
        let from = at.checked_sub(base)? as usize;
        let two = text.get(from..from + 2)?;
        Some(u16::from_le_bytes([two[0], two[1]]))
    };
    let mut piece = Piece::EMPTY;
    let mut code = vec![0; MOST * 96];
    let (mut pieces, mut of_program, mut made) = (0_u64, 0_u64, 0_u64);
    let since = std::time::Instant::now();
    for _ in 0..number(5) {
        let mut at = start;
        while at - start < size - 1024 {
            emit::read(&mut piece, at, 0, &fetch);
            let stubs = Stubs::default();
            assert!(emit::write(
                &mut piece, &mut code, 0x1000, stubs, at, false, &fetch
            ));
            pieces += 1;
            of_program += piece.count as u64;
            made += piece.size as u64;
            let last = &piece.all[piece.count - 1];
            at = (last.at + u32::from(last.size)) | at & 1;
        }
    }
    let each = since.elapsed().as_nanos() as u64 / pieces;
    println!(
        "{pieces} pieces of {} and {} instructions, {each} ns each",
        of_program / pieces,
        made / pieces
    );
}
