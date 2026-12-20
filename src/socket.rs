//! A local socket for tools that accept one instead of a certificate (`gh`).
//! The standard library has no stable Unix sockets on Windows yet.

use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use tokio::io::Interest;
use tokio::net::TcpStream;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, INVALID_SOCKET, SOCK_STREAM, SOCKADDR_UN, SOCKET, WSAGetLastError, accept, bind,
    listen, socket,
};
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

/// Windows accepts no longer path for a local socket, in bytes.
const LONGEST: usize = 107;

/// Listens until it is dropped. Tokio only watches the socket, so it does not
/// matter that it takes it for a stream.
pub struct LocalSocket(TcpStream);

impl LocalSocket {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let text = path.to_str().filter(|text| text.len() <= LONGEST);
        let text = text.ok_or(io::ErrorKind::InvalidFilename)?;
        let mut address = SOCKADDR_UN {
            sun_family: AF_UNIX,
            ..Default::default()
        };
        for (to, from) in address.sun_path.iter_mut().zip(text.bytes()) {
            *to = from as i8;
        }
        // SAFETY: WinSock is already started by the TCP listener.
        let listener = own(unsafe { socket(i32::from(AF_UNIX), SOCK_STREAM, 0) })?;
        let number = listener.as_raw_socket() as SOCKET;
        let size = size_of::<SOCKADDR_UN>() as i32;
        // SAFETY: `address` and `listener` outlive both calls.
        let listens = unsafe {
            bind(number, (&raw const address).cast(), size) == 0 && listen(number, 64) == 0
        };
        if !listens {
            return Err(last_error());
        }
        TcpStream::from_std(listener).map(Self)
    }

    pub async fn accept(&self) -> io::Result<TcpStream> {
        // SAFETY: the listener is open as long as `self`.
        let next =
            || own(unsafe { accept(self.0.as_raw_socket() as SOCKET, null_mut(), null_mut()) });
        loop {
            self.0.readable().await?;
            match self.0.try_io(Interest::READABLE, next) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                stream => return TcpStream::from_std(stream?),
            }
        }
    }
}

/// A path for a socket in `folder`, which must exist. Where the name of the user
/// makes it too long, Windows may know a short one.
pub fn path_in(folder: &Path) -> PathBuf {
    let path = folder.join("gh.sock");
    if path.to_string_lossy().len() <= LONGEST {
        return path;
    }
    let long: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
    let mut short = [0u16; 1024];
    // SAFETY: `long` ends with a zero, and the size of `short` is given.
    let length = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), 1024) };
    match short.get(..length as usize) {
        Some(short) if length > 0 => {
            PathBuf::from(std::ffi::OsString::from_wide(short)).join("gh.sock")
        }
        _ => path,
    }
}

/// Takes a new socket over, so that it is closed once.
fn own(number: SOCKET) -> io::Result<std::net::TcpStream> {
    if number == INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: nobody else has seen this number.
    let socket = unsafe { std::net::TcpStream::from_raw_socket(number as RawSocket) };
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn last_error() -> io::Error {
    // SAFETY: reads a thread-local number.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::vault::random_text;

    /// Windows gives the number of a closed socket to the next one.
    #[tokio::test]
    async fn a_closed_socket_takes_nothing_from_the_next_one() {
        let folder = std::env::temp_dir().join(format!("hk-{}", random_text(8).unwrap()));
        std::fs::create_dir_all(&folder).unwrap();
        let _windows_sockets_run = TcpListener::bind("127.0.0.1:0").unwrap();
        for n in 0..500 {
            drop(LocalSocket::bind(&folder.join(format!("{n}.sock"))).unwrap());
            let next = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = next.local_addr().unwrap();
            let _near = std::net::TcpStream::connect(address).unwrap();
            next.set_nonblocking(true).unwrap();
            let begin = Instant::now();
            while next.accept().is_err() {
                assert!(begin.elapsed() < Duration::from_secs(2), "{n} lost it");
                std::thread::yield_now();
            }
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
