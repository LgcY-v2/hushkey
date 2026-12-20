//! A proxy as a company or a tool such as Clash has it: CONNECT and SOCKS 5 on one
//! port. Every way through it leads to one address on this PC.

use std::io::{Read, Result, Write, copy};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::spawn;

use super::text;

pub struct Proxy {
    pub address: SocketAddr,
    /// What it was asked for, with the name and password it was given.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    pub fn to(site: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let note = asked.clone();
        spawn(move || {
            for stream in listener.incoming() {
                let note = note.clone();
                spawn(move || carry(stream?, site, &note));
            }
        });
        Self { address, asked }
    }

    pub fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

fn carry(mut near: TcpStream, site: SocketAddr, note: &Mutex<Vec<String>>) -> Result<()> {
    let mut first = [0];
    near.peek(&mut first)?;
    let asked = if first == [5] {
        socks(&mut near)?
    } else {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.extend(take(&mut near, 1)?);
        }
        near.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
        text(&head)
    };
    note.lock().unwrap().push(asked);
    let mut far = TcpStream::connect(site)?;
    let (mut near_in, mut far_out) = (near.try_clone()?, far.try_clone()?);
    spawn(move || {
        copy(&mut near_in, &mut far_out)?;
        far_out.shutdown(Shutdown::Write)
    });
    copy(&mut far, &mut near)?;
    near.shutdown(Shutdown::Write)
}

/// Returns `name:password@host:port`.
fn socks(near: &mut TcpStream) -> Result<String> {
    const WITH_PASSWORD: u8 = 2;
    let count = take(near, 2)?[1];
    let way = match take(near, count)?.contains(&WITH_PASSWORD) {
        true => WITH_PASSWORD,
        false => 0,
    };
    near.write_all(&[5, way])?;
    let mut asked = String::new();
    if way == WITH_PASSWORD {
        take(near, 1)?;
        let (name, password) = (take_text(near)?, take_text(near)?);
        asked = format!("{name}:{password}@");
        near.write_all(&[1, 0])?;
    }
    take(near, 4)?;
    let host = take_text(near)?;
    let port = take(near, 2)?;
    near.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    Ok(format!("{asked}{host}:{port}"))
}

fn take(stream: &mut TcpStream, count: u8) -> Result<Vec<u8>> {
    let mut bytes = vec![0; count.into()];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Its first byte is its length.
fn take_text(stream: &mut TcpStream) -> Result<String> {
    let length = take(stream, 1)?[0];
    Ok(text(&take(stream, length)?))
}
