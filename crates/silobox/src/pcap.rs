//! `silobox capture`: the packets of a container, or of an interface of the computer, in the
//! pcap format that Wireshark reads.

use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silobox_engine_windows::{Capture, catch_interrupts, interrupted};

use crate::Failure;
use crate::home::{Home, number};

/// The most a packet can be.
const LARGEST: usize = 65535;

/// Writes packets to `file`, or to the output if it is `-`, until Ctrl+C or, for a container,
/// its end. `target` is a container, or an address of this computer.
pub fn capture(target: &str, file: &str) -> Result<(), Failure> {
    let (address, container) = match target.parse::<Ipv4Addr>() {
        Ok(address) => (address, None),
        Err(_) => {
            let home = Home::windows()?;
            let record = home.find(target)?;
            let address = record
                .state
                .address
                .as_deref()
                .filter(|_| home.is_running(&record))
                .ok_or("it is not running with a network")?
                .parse()?;
            (address, Some((home, record)))
        }
    };
    if file == "-" && io::stdout().is_terminal() {
        return Err("packets are not text: choose a file with -w, or pipe them".into());
    }
    let capture = match &container {
        Some((_, record)) => Capture::inside(number(&record.id)?, address)?,
        None => Capture::start(address)?,
    };
    catch_interrupts()?;
    let mut out: Box<dyn Write> = match file {
        "-" => Box::new(io::stdout().lock()),
        file => Box::new(File::create(file).map_err(|e| format!("{file}: {e}"))?),
    };
    out = Box::new(BufWriter::new(out));
    out.write_all(&header())?;
    out.flush()?;
    eprintln!("capturing on {address}; Ctrl+C to end");
    let mut buffer = vec![0; LARGEST];
    let mut count = 0_u64;
    let mut checked = Instant::now();
    while !interrupted() {
        let packet = capture.next(&mut buffer)?;
        if checked.elapsed() > Duration::from_millis(200) {
            checked = Instant::now();
            out.flush()?;
            if container
                .as_ref()
                .is_some_and(|(home, record)| !home.is_running(record))
            {
                break;
            }
        }
        let Some(packet) = packet else {
            continue;
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        out.write_all(&packet_header(packet.len(), now))?;
        out.write_all(packet)?;
        count += 1;
    }
    out.flush()?;
    eprintln!("{count} packets");
    Ok(())
}

/// The start of a pcap file with packets that begin at their IP header.
fn header() -> Vec<u8> {
    const RAW_IP: u32 = 101;
    let mut out = 0xa1b2_c3d4_u32.to_le_bytes().to_vec();
    // Version 2.4.
    out.extend([2, 0, 4, 0]);
    for field in [0, 0, LARGEST as u32, RAW_IP] {
        out.extend(field.to_le_bytes());
    }
    out
}

fn packet_header(size: usize, time: Duration) -> Vec<u8> {
    [
        // Good until 2106.
        time.as_secs() as u32,
        time.subsec_micros(),
        size as u32,
        size as u32,
    ]
    .iter()
    .flat_map(|field| field.to_le_bytes())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_have_the_sizes_of_the_format() {
        assert_eq!(header().len(), 24);
        let header = packet_header(60, Duration::from_micros(3_000_005));
        assert_eq!(header, [3, 0, 0, 0, 5, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0]);
    }
}
