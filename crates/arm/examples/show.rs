//! Shows the code that a piece of a program becomes: `show FILE OFFSET ADDRESS [bytes to a file]`. An
//! odd address is of Thumb.

use std::io::Write;

use silobox_arm::emit::{self, MOST, Piece, Stubs};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let number = |i: usize| u32::from_str_radix(&args[i], 16).expect("a number");
    let file = std::fs::read(&args[1]).expect("a file");
    let (offset, mut at) = (number(2), number(3));
    let base = at & !1;
    let fetch = |at: u32| {
        let from = at.checked_sub(base)? as usize + offset as usize;
        let two = file.get(from..from + 2)?;
        Some(u16::from_le_bytes([two[0], two[1]]))
    };
    let mut out = Vec::new();
    for _ in 0..args.get(5).map_or(1, |n| n.parse().expect("how many")) {
        let mut piece = Piece::EMPTY;
        emit::read(&mut piece, at, 0, &fetch);
        let mut code = vec![0; MOST * 64];
        let stubs = Stubs::default();
        assert!(emit::write(
            &mut piece, &mut code, 0x1000, stubs, at, false, &fetch
        ));
        for i in 0..piece.count {
            println!(
                "{:x}: {} when {} {:?}",
                piece.all[i].at,
                piece.starts[i + 1] - piece.starts[i],
                piece.all[i].when,
                piece.all[i].op
            );
        }
        println!("{} from {}", piece.size, piece.count);
        out.extend(code[..piece.size].iter().flat_map(|w| w.to_le_bytes()));
        out.extend([0x1f, 0x20, 0x03, 0xd5].repeat(2));
        let last = &piece.all[piece.count - 1];
        at = (last.at + u32::from(last.size)) | at & 1;
    }
    std::fs::File::create(&args[4])
        .and_then(|mut file| file.write_all(&out))
        .expect("written");
}
