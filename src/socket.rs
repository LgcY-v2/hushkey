//! A local socket for tools that accept one instead of a certificate (`gh`).
//! The standard library has no stable Unix sockets on Windows yet.

use std::io;
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::path::Path;

use tokio::net::TcpStream;
use tokio::sync::mpsc;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, INVALID_SOCKET, SOCK_STREAM, SOCKADDR_UN, SOCKET, WSAGetLastError, accept, bind,
    closesocket, listen, socket,
};

pub struct LocalSocket {
    listener: SOCKET,
    arrivals: mpsc::Receiver<std::net::TcpStream>,
}

impl LocalSocket {
    /// Needs a path of at most 107 bytes. Closing is done by dropping it.
    pub fn bind(path: &Path) -> io::Result<Self> {
        let text = path
            .to_str()
            .filter(|t| t.len() < 108)
            .ok_or(io::ErrorKind::InvalidFilename)?;
        let mut address = SOCKADDR_UN {
            sun_family: AF_UNIX,
            ..Default::default()
        };
        for (to, from) in address.sun_path.iter_mut().zip(text.bytes()) {
            *to = from as i8;
        }
        // SAFETY: plain socket calls; `address` outlives them and its size is
        // given. WinSock is already started by the TCP listener.
        let listener = unsafe {
            let listener = socket(i32::from(AF_UNIX), SOCK_STREAM, 0);
            if listener == INVALID_SOCKET {
                return Err(last_error());
            }
            let size = size_of::<SOCKADDR_UN>() as i32;
            if bind(listener, (&raw const address).cast(), size) != 0 || listen(listener, 64) != 0 {
                let error = last_error();
                closesocket(listener);
                return Err(error);
            }
            listener
        };
        let (send, arrivals) = mpsc::channel(8);
        std::thread::spawn(move || {
            loop {
                // SAFETY: an accepted socket is ours; the stream closes it.
                let stream = unsafe {
                    let client = accept(listener, std::ptr::null_mut(), std::ptr::null_mut());
                    if client == INVALID_SOCKET {
                        return;
                    }
                    std::net::TcpStream::from_raw_socket(client as RawSocket)
                };
                if send.blocking_send(stream).is_err() {
                    return;
                }
            }
        });
        Ok(Self { listener, arrivals })
    }

    pub async fn accept(&mut self) -> io::Result<TcpStream> {
        let stream = self
            .arrivals
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        stream.set_nonblocking(true)?;
        TcpStream::from_std(stream)
    }
}

impl Drop for LocalSocket {
    fn drop(&mut self) {
        // SAFETY: closed once. It also wakes the thread, which then ends.
        unsafe { closesocket(self.listener) };
    }
}

fn last_error() -> io::Error {
    // SAFETY: reads a thread-local number.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}
