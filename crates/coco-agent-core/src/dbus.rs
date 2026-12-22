//! Just enough D-Bus to call systemd's manager on its private socket,
//! `/run/systemd/private`, as `systemctl` does when root runs it: one method
//! call and its reply, with no message bus in between. The system bus
//! (dbus-daemon) is not needed, and a server may not have it.
//!
//! The wire format is the one in the D-Bus specification. Messages are
//! written little-endian. Replies are read in either byte order. Signals,
//! which systemd sends to every client of that socket, are skipped.

use crate::Result;
use std::io::{Read, Write};
use std::time::Instant;

/// The largest message read. systemd's replies and signals are far smaller.
const MAX_MESSAGE: usize = 1 << 20;

const METHOD_CALL: u8 = 1;
const METHOD_RETURN: u8 = 2;
const ERROR: u8 = 3;

const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

/// Writes a message header or body, little-endian. Alignment is counted
/// from the first byte written. That byte must sit on an 8-byte boundary
/// of the message, as the header's and the body's do.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn pad(&mut self, align: usize) {
        while self.buf.len() % align != 0 {
            self.buf.push(0);
        }
    }

    pub fn byte(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.pad(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.pad(8);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u32(u32::from(v));
    }

    /// A string or an object path.
    pub fn str(&mut self, s: &str) -> Result<()> {
        if s.contains('\0') {
            return Err("a D-Bus string cannot hold a NUL byte".into());
        }
        let len = u32::try_from(s.len()).map_err(|_| "D-Bus string too long")?;
        self.u32(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub fn signature(&mut self, s: &str) -> Result<()> {
        let len = u8::try_from(s.len()).map_err(|_| "D-Bus signature too long")?;
        if s.contains('\0') {
            return Err("a D-Bus signature cannot hold a NUL byte".into());
        }
        self.buf.push(len);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    /// An array whose elements align to `align` bytes (8 for structs): its
    /// length in bytes, the padding before the first element (also when
    /// there is none), then the elements.
    pub fn array(
        &mut self,
        align: usize,
        elements: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.pad(4);
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0; 4]);
        self.pad(align);
        let start = self.buf.len();
        elements(self)?;
        let len = u32::try_from(self.buf.len() - start).map_err(|_| "D-Bus array too long")?;
        self.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
        Ok(())
    }

    /// One `(sv)` entry, as in systemd's unit property lists: the name,
    /// then a variant of type `sig` whose value `value` writes.
    pub fn property(
        &mut self,
        name: &str,
        sig: &str,
        value: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.pad(8);
        self.str(name)?;
        self.signature(sig)?;
        value(self)
    }
}

/// A call to systemd's manager object: `member`, with arguments of type
/// `signature` that `body` writes.
pub fn manager_call(
    serial: u32,
    member: &str,
    signature: &str,
    body: impl FnOnce(&mut Writer) -> Result<()>,
) -> Result<Vec<u8>> {
    if serial == 0 {
        return Err("a D-Bus serial cannot be 0".into());
    }
    let mut w = Writer::new();
    body(&mut w)?;
    let body = w.into_bytes();
    let mut h = Writer::new();
    h.byte(b'l');
    h.byte(METHOD_CALL);
    h.byte(0);
    h.byte(1);
    h.u32(u32::try_from(body.len()).map_err(|_| "D-Bus body too long")?);
    h.u32(serial);
    h.array(8, |h| {
        h.pad(8);
        h.byte(FIELD_PATH);
        h.signature("o")?;
        h.str("/org/freedesktop/systemd1")?;
        h.pad(8);
        h.byte(FIELD_INTERFACE);
        h.signature("s")?;
        h.str("org.freedesktop.systemd1.Manager")?;
        h.pad(8);
        h.byte(FIELD_MEMBER);
        h.signature("s")?;
        h.str(member)?;
        h.pad(8);
        h.byte(FIELD_DESTINATION);
        h.signature("s")?;
        h.str("org.freedesktop.systemd1")?;
        if !signature.is_empty() {
            h.pad(8);
            h.byte(FIELD_SIGNATURE);
            h.signature("g")?;
            h.signature(signature)?;
        }
        Ok(())
    })?;
    // The body starts on an 8-byte boundary.
    h.pad(8);
    let mut msg = h.into_bytes();
    msg.extend_from_slice(&body);
    if msg.len() > MAX_MESSAGE {
        return Err("D-Bus message too long".into());
    }
    Ok(msg)
}

/// What came back for a call.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// The method returned.
    Return,
    /// The method failed: the error's name and its message.
    Error(String, String),
}

/// Logs in as `uid` (SASL EXTERNAL: the server checks it against the
/// socket's peer credentials), sends `msg`, a method call made by
/// [`manager_call`], and waits until `deadline` for its reply.
pub fn call(
    stream: &mut (impl Read + Write),
    uid: u32,
    msg: &[u8],
    deadline: Instant,
) -> Result<Reply> {
    let serial = match msg.get(8..12) {
        Some(&[a, b, c, d]) if msg[0] == b'l' && msg[1] == METHOD_CALL => {
            u32::from_le_bytes([a, b, c, d])
        }
        _ => return Err("not a D-Bus method call".into()),
    };
    let uid_hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    stream.write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())?;
    let answer = read_line(stream)?;
    if !answer.starts_with("OK ") {
        return Err(format!("systemd refused the connection: {answer}").into());
    }
    stream.write_all(b"BEGIN\r\n")?;
    stream.write_all(msg)?;
    stream.flush()?;
    loop {
        if Instant::now() >= deadline {
            return Err("systemd did not answer in time".into());
        }
        let m = read_message(stream)?;
        if m.reply_serial != Some(serial) {
            continue;
        }
        match m.kind {
            METHOD_RETURN => return Ok(Reply::Return),
            ERROR => {
                return Ok(Reply::Error(
                    m.error_name.unwrap_or_default(),
                    m.error_message,
                ))
            }
            _ => continue,
        }
    }
}

/// One line of the login exchange, without its CR LF. Read a byte at a
/// time: messages follow it on the same socket.
fn read_line(r: &mut impl Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() >= 512 {
            return Err("systemd's answer is too long".into());
        }
        r.read_exact(&mut byte)?;
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    String::from_utf8(line).map_err(|_| "systemd's answer is not text".into())
}

/// The parts of a message the caller looks at.
#[derive(Debug)]
struct Message {
    kind: u8,
    reply_serial: Option<u32>,
    error_name: Option<String>,
    /// An error's text: the first argument, when it is a string.
    error_message: String,
}

fn read_message(r: &mut impl Read) -> Result<Message> {
    let mut fixed = [0u8; 16];
    r.read_exact(&mut fixed)?;
    let le = match fixed[0] {
        b'l' => true,
        b'B' => false,
        _ => return Err("systemd sent something other than a D-Bus message".into()),
    };
    if fixed[3] != 1 {
        return Err("systemd sent a message of another D-Bus version".into());
    }
    let number = |i: usize| {
        let b = [fixed[i], fixed[i + 1], fixed[i + 2], fixed[i + 3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let body_len = number(4) as usize;
    let fields_len = number(12) as usize;
    let too_long = || "systemd sent a D-Bus message too long to read";
    let fields_end = 16usize.checked_add(fields_len).ok_or_else(too_long)?;
    let body_start = fields_end.checked_add(7).ok_or_else(too_long)? & !7;
    let total = body_start.checked_add(body_len).ok_or_else(too_long)?;
    if total > MAX_MESSAGE {
        return Err(too_long().into());
    }
    let mut buf = vec![0u8; total];
    buf[..16].copy_from_slice(&fixed);
    r.read_exact(&mut buf[16..])?;

    let mut m = Message {
        kind: fixed[1],
        reply_serial: None,
        error_name: None,
        error_message: String::new(),
    };
    let mut signature = "";
    let mut h = Reader {
        buf: &buf,
        pos: 16,
        end: fields_end,
        le,
    };
    while h.pos < h.end {
        h.align(8)?;
        let code = h.byte()?;
        match (code, h.signature()?) {
            (FIELD_REPLY_SERIAL, "u") => m.reply_serial = Some(h.u32()?),
            (FIELD_ERROR_NAME, "s") => m.error_name = Some(h.str()?.to_string()),
            (FIELD_SIGNATURE, "g") => signature = h.signature()?,
            (_, t) if t.len() == 1 => h.skip(t.as_bytes()[0])?,
            _ => return Err("systemd sent a D-Bus header this client cannot read".into()),
        }
    }
    if buf[fields_end..body_start].iter().any(|&b| b != 0) {
        return Err("systemd sent a D-Bus message with bad padding".into());
    }
    if m.kind == ERROR && signature.starts_with('s') {
        let mut body = Reader {
            buf: &buf,
            pos: body_start,
            end: total,
            le,
        };
        m.error_message = body.str()?.to_string();
    }
    Ok(m)
}

/// Reads values from `buf[pos..end]`. Alignment is counted from the start
/// of `buf`, which holds the whole message.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
    le: bool,
}

fn short() -> &'static str {
    "systemd sent a D-Bus message that ends too early"
}

impl<'a> Reader<'a> {
    fn align(&mut self, n: usize) -> Result<()> {
        let to = self.pos.checked_add(n - 1).ok_or_else(short)? & !(n - 1);
        if to > self.end {
            return Err(short().into());
        }
        if self.buf[self.pos..to].iter().any(|&b| b != 0) {
            return Err("systemd sent a D-Bus message with bad padding".into());
        }
        self.pos = to;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let to = self
            .pos
            .checked_add(n)
            .filter(|&to| to <= self.end)
            .ok_or_else(short)?;
        let bytes = &self.buf[self.pos..to];
        self.pos = to;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        let b = self.take(4)?;
        let b = [b[0], b[1], b[2], b[3]];
        Ok(if self.le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }

    /// Text followed by a NUL byte, `len` bytes of it before the NUL.
    fn text(&mut self, len: usize) -> Result<&'a str> {
        let b = self.take(len.checked_add(1).ok_or_else(short)?)?;
        let (text, nul) = b.split_at(len);
        if nul != [0] || text.contains(&0) {
            return Err("systemd sent a D-Bus string without its end".into());
        }
        std::str::from_utf8(text)
            .map_err(|_| "systemd sent a D-Bus string that is not UTF-8".into())
    }

    fn str(&mut self) -> Result<&'a str> {
        let len = self.u32()? as usize;
        self.text(len)
    }

    fn signature(&mut self) -> Result<&'a str> {
        let len = usize::from(self.byte()?);
        self.text(len)
    }

    /// Skips a value of the basic type `t`.
    fn skip(&mut self, t: u8) -> Result<()> {
        match t {
            b'y' => {
                self.take(1)?;
            }
            b'n' | b'q' => {
                self.align(2)?;
                self.take(2)?;
            }
            b'b' | b'i' | b'u' | b'h' => {
                self.u32()?;
            }
            b'x' | b't' | b'd' => {
                self.align(8)?;
                self.take(8)?;
            }
            b's' | b'o' => {
                self.str()?;
            }
            b'g' => {
                self.signature()?;
            }
            _ => return Err("systemd sent a D-Bus header this client cannot read".into()),
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;

    /// A socket for tests: what the server says is written in advance.
    pub(crate) struct Duplex {
        pub(crate) from_server: Cursor<Vec<u8>>,
        pub(crate) to_server: Vec<u8>,
    }

    impl Duplex {
        pub(crate) fn new(server_says: Vec<u8>) -> Self {
            Self {
                from_server: Cursor::new(server_says),
                to_server: Vec::new(),
            }
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.from_server.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.to_server.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A message from the server, little-endian: header fields as
    /// `(code, signature, value)` with `u` and `s` values, then `body`.
    pub(crate) fn server_message(
        kind: u8,
        serial: u32,
        fields: &[(u8, &str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut h = Writer::new();
        h.byte(b'l');
        h.byte(kind);
        h.byte(0);
        h.byte(1);
        h.u32(body.len() as u32);
        h.u32(serial);
        h.array(8, |h| {
            for (code, sig, value) in fields {
                h.pad(8);
                h.byte(*code);
                h.signature(sig)?;
                match *sig {
                    "u" => h.u32(value.parse().unwrap()),
                    "g" => h.signature(value)?,
                    _ => h.str(value)?,
                }
            }
            Ok(())
        })
        .unwrap();
        h.pad(8);
        let mut msg = h.into_bytes();
        msg.extend_from_slice(body);
        msg
    }

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn ping(serial: u32) -> Vec<u8> {
        manager_call(serial, "Ping", "", |_| Ok(())).unwrap()
    }

    #[test]
    fn writes_a_method_call_as_the_specification_lays_it_out() {
        let msg = manager_call(1, "StartUnit", "ss", |w| {
            w.str("a.service")?;
            w.str("fail")
        })
        .unwrap();
        // Fixed header: little-endian, method call, no flags, version 1,
        // body length, serial, then the header fields' length.
        assert_eq!(&msg[..4], b"l\x01\x00\x01");
        let body_len = u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize;
        assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 1);
        let fields_len = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
        // The path: code 1, signature "o", then the string at offset 20.
        assert_eq!(&msg[16..20], b"\x01\x01o\x00");
        assert_eq!(u32::from_le_bytes(msg[20..24].try_into().unwrap()), 25);
        assert_eq!(&msg[24..50], b"/org/freedesktop/systemd1\0");
        // The interface starts on the next 8-byte boundary, 56.
        assert_eq!(&msg[50..56], &[0; 6]);
        assert_eq!(&msg[56..60], b"\x02\x01s\x00");
        assert_eq!(u32::from_le_bytes(msg[60..64].try_into().unwrap()), 32);
        assert_eq!(&msg[64..97], b"org.freedesktop.systemd1.Manager\0");
        // Member at 104, destination at 128, signature at 160.
        assert_eq!(&msg[104..108], b"\x03\x01s\x00");
        assert_eq!(&msg[108..112], &9u32.to_le_bytes());
        assert_eq!(&msg[112..122], b"StartUnit\0");
        assert_eq!(&msg[128..132], b"\x06\x01s\x00");
        assert_eq!(&msg[136..161], b"org.freedesktop.systemd1\0");
        assert_eq!(&msg[168..176], b"\x08\x01g\x00\x02ss\x00");
        assert_eq!(fields_len, 176 - 16);
        // The body on the 8-byte boundary after the header.
        assert_eq!(msg.len(), 176 + body_len);
        assert_eq!(&msg[176..180], &9u32.to_le_bytes());
        assert_eq!(&msg[180..190], b"a.service\0");
        assert_eq!(&msg[190..192], &[0; 2]);
        assert_eq!(&msg[192..196], &4u32.to_le_bytes());
        assert_eq!(&msg[196..201], b"fail\0");
        assert_eq!(body_len, 201 - 176);

        assert!(manager_call(0, "Ping", "", |_| Ok(())).is_err());
        assert!(manager_call(1, "Ping", "s", |w| w.str("a\0b")).is_err());
    }

    #[test]
    fn writes_arrays_with_their_padding_also_when_empty() {
        let mut w = Writer::new();
        w.byte(7);
        w.array(8, |_| Ok(())).unwrap();
        // Length at 4, then padding to 8 before the (absent) first element.
        assert_eq!(w.into_bytes(), [7, 0, 0, 0, 0, 0, 0, 0]);

        let mut w = Writer::new();
        w.array(8, |w| {
            w.property("PIDs", "au", |w| {
                w.array(4, |w| {
                    w.u32(4242);
                    Ok(())
                })
            })?;
            w.property("SendSIGHUP", "b", |w| {
                w.bool(true);
                Ok(())
            })
        })
        .unwrap();
        let b = w.into_bytes();
        // The length counts from the first element, after the padding.
        assert_eq!(&b[..4], &48u32.to_le_bytes());
        assert_eq!(&b[4..8], &[0; 4]);
        assert_eq!(&b[8..12], &4u32.to_le_bytes());
        assert_eq!(&b[12..17], b"PIDs\0");
        assert_eq!(&b[17..21], b"\x02au\0");
        assert_eq!(&b[24..28], &4u32.to_le_bytes());
        assert_eq!(&b[28..32], &4242u32.to_le_bytes());
        assert_eq!(&b[32..36], &10u32.to_le_bytes());
        assert_eq!(&b[36..47], b"SendSIGHUP\0");
        assert_eq!(&b[47..50], b"\x01b\0");
        assert_eq!(&b[52..56], &1u32.to_le_bytes());
        assert_eq!(b.len(), 56);
    }

    #[test]
    fn calls_and_reads_the_reply_past_signals() {
        let mut server = b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec();
        // A signal first, as systemd sends every client of its socket.
        server.extend(server_message(
            4,
            90,
            &[
                (FIELD_PATH, "o", "/org/freedesktop/systemd1"),
                (FIELD_INTERFACE, "s", "org.freedesktop.systemd1.Manager"),
                (FIELD_MEMBER, "s", "JobNew"),
                (FIELD_SIGNATURE, "g", "uos"),
            ],
            &[0; 8],
        ));
        // A reply to another serial, then ours.
        server.extend(server_message(
            2,
            91,
            &[(FIELD_REPLY_SERIAL, "u", "6")],
            &[],
        ));
        let mut body = Writer::new();
        body.str("/org/freedesktop/systemd1/job/77").unwrap();
        server.extend(server_message(
            2,
            92,
            &[(FIELD_REPLY_SERIAL, "u", "5"), (FIELD_SIGNATURE, "g", "o")],
            &body.into_bytes(),
        ));
        let mut s = Duplex::new(server);
        let msg = ping(5);
        assert_eq!(call(&mut s, 0, &msg, later()).unwrap(), Reply::Return);
        let mut sent = b"\0AUTH EXTERNAL 30\r\nBEGIN\r\n".to_vec();
        sent.extend(&msg);
        assert_eq!(s.to_server, sent);
    }

    #[test]
    fn reports_errors_and_refusals() {
        let mut server = b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec();
        let mut body = Writer::new();
        body.str("Unit x.scope already exists.").unwrap();
        server.extend(server_message(
            ERROR,
            3,
            &[
                (FIELD_ERROR_NAME, "s", "org.freedesktop.systemd1.UnitExists"),
                (FIELD_REPLY_SERIAL, "u", "1"),
                (FIELD_SIGNATURE, "g", "s"),
            ],
            &body.into_bytes(),
        ));
        let mut s = Duplex::new(server);
        assert_eq!(
            call(&mut s, 1000, &ping(1), later()).unwrap(),
            Reply::Error(
                "org.freedesktop.systemd1.UnitExists".into(),
                "Unit x.scope already exists.".into()
            )
        );
        // The uid as its decimal digits in hex.
        assert!(s.to_server.starts_with(b"\0AUTH EXTERNAL 31303030\r\n"));

        let mut s = Duplex::new(b"REJECTED EXTERNAL\r\n".to_vec());
        let e = call(&mut s, 0, &ping(1), later()).unwrap_err();
        assert!(e.to_string().contains("REJECTED EXTERNAL"), "{e}");
        assert!(!s.to_server.windows(5).any(|w| w == b"BEGIN"));

        // The server hangs up before it answers.
        let mut s = Duplex::new(b"OK 00\r\n".to_vec());
        assert!(call(&mut s, 0, &ping(1), later()).is_err());

        // Past the deadline, the reply is not waited for.
        let mut server = b"OK 00\r\n".to_vec();
        server.extend(server_message(2, 2, &[(FIELD_REPLY_SERIAL, "u", "1")], &[]));
        let mut s = Duplex::new(server);
        assert!(call(&mut s, 0, &ping(1), Instant::now()).is_err());

        assert!(call(&mut Duplex::new(Vec::new()), 0, b"nonsense", later()).is_err());
    }

    #[test]
    fn reads_big_endian_replies() {
        let mut server = b"OK 00\r\n".to_vec();
        server.extend([
            b'B',
            2,
            0,
            1, // big-endian method return, version 1
            0,
            0,
            0,
            0, // no body
            0,
            0,
            0,
            7, // serial
            0,
            0,
            0,
            8, // header fields: 8 bytes
            FIELD_REPLY_SERIAL,
            1,
            b'u',
            0,
            0,
            0,
            0,
            9,
        ]);
        let mut s = Duplex::new(server);
        assert_eq!(call(&mut s, 0, &ping(9), later()).unwrap(), Reply::Return);
    }

    #[test]
    fn refuses_odd_messages() {
        let read = |msg: Vec<u8>| read_message(&mut Cursor::new(msg));
        let good = server_message(2, 1, &[(FIELD_REPLY_SERIAL, "u", "1")], &[]);
        assert_eq!(read(good.clone()).unwrap().reply_serial, Some(1));
        // Each byte cut off the end.
        for n in 0..good.len() {
            assert!(read(good[..n].to_vec()).is_err(), "{n}");
        }
        // Another byte order mark, another version.
        let mut bad = good.clone();
        bad[0] = b'x';
        assert!(read(bad).is_err());
        let mut bad = good.clone();
        bad[3] = 2;
        assert!(read(bad).is_err());
        // Header fields claiming more than the message holds.
        let mut bad = good.clone();
        bad[12..16].copy_from_slice(&(u32::MAX - 8).to_le_bytes());
        assert!(read(bad).is_err());
        // A body over the limit is not read.
        let mut bad = good.clone();
        bad[4..8].copy_from_slice(&(MAX_MESSAGE as u32).to_le_bytes());
        assert!(read(bad).is_err());
        // Padding that is not zero.
        let mut padded = server_message(
            2,
            1,
            &[
                (FIELD_DESTINATION, "s", "x"),
                (FIELD_REPLY_SERIAL, "u", "1"),
            ],
            &[],
        );
        assert!(read(padded.clone()).is_ok());
        let gap = 16 + 4 + 4 + 2; // the field, the string, its NUL
        padded[gap] = 1;
        assert!(read(padded).is_err());
        // A string whose NUL is missing.
        let mut unended = server_message(2, 1, &[(FIELD_DESTINATION, "s", "abc")], &[]);
        unended[16 + 8 + 3] = b'x';
        assert!(read(unended).is_err());
        // A header field of a container type.
        let mut fields = Writer::new();
        fields.byte(b'l');
        fields.byte(2);
        fields.byte(0);
        fields.byte(1);
        fields.u32(0);
        fields.u32(1);
        fields
            .array(8, |h| {
                h.pad(8);
                h.byte(9);
                h.signature("as")?;
                h.array(4, |_| Ok(()))
            })
            .unwrap();
        fields.pad(8);
        assert!(read(fields.into_bytes()).is_err());
    }

    #[test]
    fn skips_unknown_header_fields_of_basic_types() {
        let mut h = Writer::new();
        h.byte(b'l');
        h.byte(2);
        h.byte(0);
        h.byte(1);
        h.u32(0);
        h.u32(1);
        h.array(8, |h| {
            for (code, sig) in [(20u8, "y"), (21, "q"), (22, "t"), (23, "g"), (24, "o")] {
                h.pad(8);
                h.byte(code);
                h.signature(sig)?;
                match sig {
                    "y" => h.byte(1),
                    "q" => h.buf.extend_from_slice(&[1, 0]),
                    "t" => {
                        h.pad(8);
                        h.buf.extend_from_slice(&[1; 8]);
                    }
                    "g" => h.signature("a{sv}")?,
                    _ => h.str("/x")?,
                }
            }
            h.pad(8);
            h.byte(FIELD_REPLY_SERIAL);
            h.signature("u")?;
            h.u32(1);
            Ok(())
        })
        .unwrap();
        h.pad(8);
        let m = read_message(&mut Cursor::new(h.into_bytes())).unwrap();
        assert_eq!(m.reply_serial, Some(1));
    }
}
