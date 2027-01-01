use rand::{rngs::OsRng, RngCore};
use std::{fmt::Write, io};
use subtle::ConstantTimeEq;

pub(super) fn new_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    OsRng.try_fill_bytes(&mut bytes).map_err(io::Error::other)?;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        write!(token, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(token)
}

pub(super) fn valid_token(header: &str, expected: &str) -> bool {
    matches!(field(header, "X-Chain-Home-Token"), Ok(Some(value))
        if bool::from(expected.as_bytes().ct_eq(value.as_bytes())))
}

pub(super) fn field<'a>(header: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
    let mut matches = header
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name));
    let value = matches.next().map(|(_, v)| v.trim());
    if matches.next().is_some() {
        return Err(());
    }
    Ok(value)
}
