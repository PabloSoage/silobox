//! The graphics cards of the computer: which ones they are, and how people number them.

use crate::win::Error;

windows_link::link!("gdi32.dll" "system" fn D3DKMTEnumAdapters2(list: *mut List) -> i32);
windows_link::link!("gdi32.dll" "system" fn D3DKMTQueryAdapterInfo(query: *const Query) -> i32);
windows_link::link!("gdi32.dll" "system" fn D3DKMTCloseAdapter(adapter: *const u32) -> i32);

/// `D3DKMT_ENUMADAPTERS2`
#[repr(C)]
struct List {
    count: u32,
    cards: *mut Listed,
}

/// `D3DKMT_ADAPTERINFO`
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Listed {
    adapter: u32,
    number: [u32; 2],
    outputs: u32,
    precise: u32,
}

/// `D3DKMT_QUERYADAPTERINFO`
#[repr(C)]
struct Query {
    adapter: u32,
    kind: u32,
    data: *mut u32,
    size: u32,
}

/// The cards that a container is to see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cards {
    /// The numbers that Windows gives them, with the one of the card that is only a program.
    pub numbers: Vec<[u32; 2]>,
    /// The PCI buses of the ones of NVIDIA.
    pub buses: Vec<u32>,
}

/// A card, in the order of the numbers that people use: first the ones of NVIDIA, as
/// `nvidia-smi` numbers them, by their place, and then the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Card {
    other: bool,
    /// Bus, device and function.
    place: [u32; 3],
    number: [u32; 2],
}

/// Finds the cards that people call `numbers`.
pub fn find_cards(numbers: &[u32]) -> Result<Cards, Error> {
    let (cards, programs) = list()?;
    pick(cards, programs, numbers)
}

fn pick(mut cards: Vec<Card>, programs: Vec<[u32; 2]>, wanted: &[u32]) -> Result<Cards, Error> {
    cards.sort_unstable();
    let mut found = Cards {
        numbers: programs,
        buses: Vec::new(),
    };
    for &number in wanted {
        let card = cards
            .get(number as usize)
            .ok_or(Error::NoCard(number, cards.len()))?;
        if !found.numbers.contains(&card.number) {
            found.numbers.push(card.number);
            if !card.other {
                found.buses.push(card.place[0]);
            }
        }
    }
    Ok(found)
}

/// The real cards, and the numbers of the ones that are only a program. The rest are screens of
/// other computers and the like, that draw with one of the real ones.
fn list() -> Result<(Vec<Card>, Vec<[u32; 2]>), Error> {
    /// What it is, its place, and its maker, model and the like.
    const KIND: u32 = 15;
    const PLACE: u32 = 6;
    const MAKER: u32 = 31;
    const RENDERS: u32 = 1;
    const SOFTWARE: u32 = 1 << 2;
    const NVIDIA: u32 = 0x10de;
    const AMD: u32 = 0x1002;
    const INTEL: u32 = 0x8086;
    let mut listed = [Listed::default(); 64];
    let mut list = List {
        count: listed.len() as u32,
        cards: listed.as_mut_ptr(),
    };
    // SAFETY: the list has room for as many as it says.
    let status = unsafe { D3DKMTEnumAdapters2(&mut list) };
    if status < 0 {
        return Err(Error::Answer(format!(
            "listing the graphics cards: {status:#x}"
        )));
    }
    let (mut cards, mut programs) = (Vec::new(), Vec::new());
    for card in &listed[..list.count as usize] {
        let kind = ask::<1>(card.adapter, KIND).map_or(0, |k| k[0]);
        let maker = ask::<7>(card.adapter, MAKER).map_or(0, |m| m[1]);
        if kind & RENDERS != 0 && kind & SOFTWARE != 0 {
            programs.push(card.number);
        } else if kind & RENDERS != 0
            && [NVIDIA, AMD, INTEL].contains(&maker)
            && let Some(place) = ask(card.adapter, PLACE)
        {
            cards.push(Card {
                other: maker != NVIDIA,
                place,
                number: card.number,
            });
        }
        // SAFETY: it was opened by the list, and is closed once.
        unsafe { D3DKMTCloseAdapter(&card.adapter) };
    }
    Ok((cards, programs))
}

fn ask<const N: usize>(adapter: u32, kind: u32) -> Option<[u32; N]> {
    let mut answer = [0; N];
    let query = Query {
        adapter,
        kind,
        data: answer.as_mut_ptr(),
        size: size_of_val(&answer) as u32,
    };
    // SAFETY: the answer has the size that it says.
    (unsafe { D3DKMTQueryAdapterInfo(&query) } >= 0).then_some(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards_are_numbered_by_their_place_and_nvidia_first() {
        let card = |other, bus, number| Card {
            other,
            place: [bus, 0, 0],
            number: [number, 0],
        };
        let cards = vec![card(true, 0, 7), card(false, 3, 8), card(false, 1, 9)];
        let find = |wanted: &[u32]| pick(cards.clone(), vec![[5, 0]], wanted);
        let found = find(&[1, 0, 1]).unwrap();
        assert_eq!(found.numbers, [[5, 0], [8, 0], [9, 0]]);
        assert_eq!(found.buses, [3, 1]);
        let found = find(&[2]).unwrap();
        assert_eq!(found.numbers, [[5, 0], [7, 0]]);
        assert!(found.buses.is_empty());
        assert!(find(&[3]).is_err());
    }

    #[test]
    fn the_cards_of_this_computer_can_be_listed() {
        list().unwrap();
    }
}
