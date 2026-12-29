//! `silobox capture`: the packets of a container, or of an interface of the computer, in the
//! pcap format that Wireshark reads.

use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silobox_engine_windows::{Capture, catch_interrupts, interrupted};

use crate::Failure;
use crate::control;
use crate::home::{Home, Os, number};

/// The most a packet can be.
const LARGEST: usize = 65535;
/// How often what has come is left in the file, for others to read it.
const PAUSE: Duration = Duration::from_millis(200);

/// Writes packets to `file`, or to the output if it is `-`, until Ctrl+C or, for a container,
/// its end. `target` is a container, or an address of this computer.
pub fn capture(target: &str, file: &str) -> Result<(), Failure> {
    if file == "-" && io::stdout().is_terminal() {
        return Err("packets are not text: choose a file with -w, or pipe them".into());
    }
    if let Ok(address) = target.parse::<Ipv4Addr>() {
        return follow(&Capture::start(address.into())?, address, file, || true);
    }
    let (home, record) = Home::having(target)?;
    if !home.is_running(&record) {
        return Err(format!("{} is not running", record.title()).into());
    }
    let address = record.state.address.as_deref();
    let address = address.ok_or("it has no network")?.parse()?;
    if home.os == Os::Linux {
        return follow_linux(&record.id, address, file);
    }
    let capture = Capture::inside(number(&record.id)?, address)?;
    follow(&capture, address, file, || home.is_running(&record))
}

/// Writes what comes to an interface of Windows, while `goes_on` says so.
fn follow(
    capture: &Capture,
    address: Ipv4Addr,
    file: &str,
    goes_on: impl Fn() -> bool,
) -> Result<(), Failure> {
    let mut out = Pcap::start(file, address)?;
    let mut buffer = vec![0; LARGEST];
    let mut checked = Instant::now();
    while !interrupted() {
        let packet = capture.next(&mut buffer)?;
        if checked.elapsed() > PAUSE {
            checked = Instant::now();
            out.to.flush()?;
            if !goes_on() {
                break;
            }
        }
        if let Some(packet) = packet {
            out.add(SystemTime::now().duration_since(UNIX_EPOCH)?, packet)?;
        }
    }
    out.end()
}

/// The same for a container of Linux, whose silobox has its packets.
fn follow_linux(id: &str, address: Ipv4Addr, file: &str) -> Result<(), Failure> {
    let packets = control::capture(id)?;
    // The first one is empty, and says that no other will be missed.
    let _ = packets.recv();
    let mut out = Pcap::start(file, address)?;
    let mut checked = Instant::now();
    while !interrupted() {
        let packet = packets.recv_timeout(PAUSE);
        if checked.elapsed() > PAUSE {
            checked = Instant::now();
            out.to.flush()?;
        }
        match packet {
            Ok((time, packet)) => out.add(time, &packet)?,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    out.end()
}

/// The file where packets go.
struct Pcap {
    to: BufWriter<Box<dyn Write>>,
    count: u64,
}

impl Pcap {
    fn start(file: &str, address: Ipv4Addr) -> Result<Self, Failure> {
        catch_interrupts()?;
        let to: Box<dyn Write> = match file {
            "-" => Box::new(io::stdout().lock()),
            file => Box::new(File::create(file).map_err(|e| format!("{file}: {e}"))?),
        };
        let mut to = BufWriter::new(to);
        to.write_all(&header())?;
        to.flush()?;
        eprintln!("capturing on {address}; Ctrl+C to end");
        Ok(Self { to, count: 0 })
    }

    fn add(&mut self, time: Duration, packet: &[u8]) -> io::Result<()> {
        self.count += 1;
        self.to.write_all(&packet_header(packet.len(), time))?;
        self.to.write_all(packet)
    }

    fn end(mut self) -> Result<(), Failure> {
        self.to.flush()?;
        eprintln!("{} packets", self.count);
        Ok(())
    }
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
