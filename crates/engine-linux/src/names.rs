//! Answers the questions about names that come by a connection, where there are rules for them or a proxy. Those
//! of one packet are answered as they are sent.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};

use silobox_common::ask;
use silobox_common::way::Said;

use crate::shared::{self, kernel};

/// The most connections at once.
const MOST: usize = 64;

/// Has a thread wait for what the bridge brings.
pub fn start() -> io::Result<()> {
    static BUSY: AtomicUsize = AtomicUsize::new(0);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let at = listener.local_addr()?;
    let servers: Vec<SocketAddr> = kernel(|k| {
        k.net.names_at = Some(at);
        let read = |s: &String| Some(SocketAddr::new(s.parse::<IpAddr>().ok()?, 53));
        shared::privately(|| k.net.servers.iter().filter_map(read).collect())
    });
    std::thread::Builder::new().spawn(move || {
        for from in listener.incoming() {
            let Ok(from) = from else {
                // With no room for more, it would fail all the time.
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            };
            if BUSY.fetch_add(1, Ordering::Relaxed) < MOST {
                let servers = servers.clone();
                let made = std::thread::Builder::new().spawn(move || {
                    // It ends when whoever asks does.
                    let _ = attend(&from, &servers);
                    BUSY.fetch_sub(1, Ordering::Relaxed);
                });
                if made.is_ok() {
                    continue;
                }
            }
            BUSY.fetch_sub(1, Ordering::Relaxed);
        }
    })?;
    Ok(())
}

fn attend(from: &TcpStream, servers: &[SocketAddr]) -> io::Result<()> {
    ask::answer_all(from, |question| {
        // What the rules say is shared, and stays there.
        let said = kernel(|k| {
            let said = k.net.way.answer(question);
            shared::privately(|| match &said {
                Said::Answer(answer) => Said::Answer(answer.clone()),
                Said::Nothing => Said::Nothing,
                Said::Ask => Said::Ask,
            })
        });
        match said {
            Said::Nothing => None,
            Said::Answer(answer) => Some(answer),
            Said::Ask => {
                let answer = ask::ask(servers, question)?;
                kernel(|k| k.net.way.learn(&answer));
                Some(answer)
            }
        }
    })
}
