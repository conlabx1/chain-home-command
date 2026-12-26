use std::collections::BTreeMap;

const MAX_ZIP_ENTRIES: usize = 512;
const MAX_XML_ENTRY_BYTES: usize = 32 * 1024 * 1024;

pub(super) struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub comp_size: u32,
    pub uncomp_size: u32,
    pub local_offset: u32,
}

pub(super) struct ZipDirectory {
    pub entries: BTreeMap<String, ZipEntry>,
    pub cd_start: usize,
}

fn u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn validate_zip_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    !name.split('/').any(|seg| seg == "..")
}

fn find_eocd(bytes: &[u8]) -> Result<(usize, u16, usize, usize), String> {
    if bytes.len() < 22 {
        return Err("invalid_zip".to_owned());
    }
    let min_pos = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if bytes.get(pos..pos + 4) == Some(b"PK\x05\x06") {
            let comment_len = u16_le(bytes, pos + 20).unwrap_or(u16::MAX) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_pos.ok_or_else(|| "invalid_zip".to_owned())?;
    if eocd >= 20 && bytes.get(eocd - 20..eocd - 16) == Some(b"PK\x06\x07") {
        return Err("zip64_unsupported".to_owned());
    }
    let disk_num = u16_le(bytes, eocd + 4).ok_or_else(|| "invalid_zip".to_owned())?;
    let cd_disk = u16_le(bytes, eocd + 6).ok_or_else(|| "invalid_zip".to_owned())?;
    let total = u16_le(bytes, eocd + 10).ok_or_else(|| "invalid_zip".to_owned())?;
    let cd_size = u32_le(bytes, eocd + 12).ok_or_else(|| "invalid_zip".to_owned())?;
    let cd_off = u32_le(bytes, eocd + 16).ok_or_else(|| "invalid_zip".to_owned())?;
    if disk_num == 0xFFFF
        || cd_disk == 0xFFFF
        || total == 0xFFFF
        || cd_size == 0xFFFF_FFFF
        || cd_off == 0xFFFF_FFFF
    {
        return Err("zip64_unsupported".to_owned());
    }
    if disk_num != 0 || cd_disk != 0 {
        return Err("invalid_zip".to_owned());
    }
    if usize::from(total) > MAX_ZIP_ENTRIES {
        return Err("too_many_zip_entries".to_owned());
    }
    let cd_start = usize::try_from(cd_off).map_err(|_| "invalid_zip".to_owned())?;
    let cd_end = cd_start
        .checked_add(usize::try_from(cd_size).map_err(|_| "invalid_zip".to_owned())?)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| "invalid_zip".to_owned())?;
    Ok((eocd, total, cd_start, cd_end))
}

pub(super) fn parse_zip_directory(bytes: &[u8]) -> Result<ZipDirectory, String> {
    let (_, total, cd_start, cd_end) = find_eocd(bytes)?;
    let mut entries = BTreeMap::new();
    let mut cursor = cd_start;
    for _ in 0..total {
        if cursor + 46 > cd_end || bytes.get(cursor..cursor + 4) != Some(b"PK\x01\x02") {
            return Err("invalid_zip".to_owned());
        }
        let flags = u16_le(bytes, cursor + 8).ok_or_else(|| "invalid_zip".to_owned())?;
        if flags & 0x0001 != 0 {
            return Err("encrypted_zip".to_owned());
        }
        let method = u16_le(bytes, cursor + 10).ok_or_else(|| "invalid_zip".to_owned())?;
        let comp_size = u32_le(bytes, cursor + 20).ok_or_else(|| "invalid_zip".to_owned())?;
        let uncomp_size = u32_le(bytes, cursor + 24).ok_or_else(|| "invalid_zip".to_owned())?;
        let name_len =
            usize::from(u16_le(bytes, cursor + 28).ok_or_else(|| "invalid_zip".to_owned())?);
        let extra_len =
            usize::from(u16_le(bytes, cursor + 30).ok_or_else(|| "invalid_zip".to_owned())?);
        let comment_len =
            usize::from(u16_le(bytes, cursor + 32).ok_or_else(|| "invalid_zip".to_owned())?);
        let local_offset = u32_le(bytes, cursor + 42).ok_or_else(|| "invalid_zip".to_owned())?;
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF {
            return Err("zip64_unsupported".to_owned());
        }
        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| "invalid_zip".to_owned())?;
        let next = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&v| v <= cd_end)
            .ok_or_else(|| "invalid_zip".to_owned())?;
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| "invalid_zip".to_owned())?
            .to_owned();
        if !validate_zip_path(&name) {
            return Err("invalid_zip_path".to_owned());
        }
        let entry = ZipEntry {
            name: name.clone(),
            method,
            comp_size,
            uncomp_size,
            local_offset,
        };
        if entries.insert(name, entry).is_some() {
            return Err("duplicate_zip_entry".to_owned());
        }
        cursor = next;
    }
    Ok(ZipDirectory { entries, cd_start })
}

pub(super) fn read_zip_entry(
    bytes: &[u8],
    entry: &ZipEntry,
    cd_start: usize,
    remaining_budget: &mut usize,
) -> Result<String, String> {
    let declared = usize::try_from(entry.uncomp_size).unwrap_or(usize::MAX);
    if declared > MAX_XML_ENTRY_BYTES {
        return Err("zip_entry_too_large".to_owned());
    }
    if declared > *remaining_budget {
        return Err("zip_workbook_too_large".to_owned());
    }
    let lo = usize::try_from(entry.local_offset).map_err(|_| "invalid_zip".to_owned())?;
    if bytes.get(lo..lo + 4) != Some(b"PK\x03\x04") {
        return Err("invalid_zip".to_owned());
    }
    let l_flags = u16_le(bytes, lo + 6).ok_or_else(|| "invalid_zip".to_owned())?;
    if l_flags & 0x0001 != 0 {
        return Err("encrypted_zip".to_owned());
    }
    let l_name = usize::from(u16_le(bytes, lo + 26).ok_or_else(|| "invalid_zip".to_owned())?);
    let l_extra = usize::from(u16_le(bytes, lo + 28).ok_or_else(|| "invalid_zip".to_owned())?);
    let l_name_start = lo.checked_add(30).ok_or_else(|| "invalid_zip".to_owned())?;
    let l_name_end = l_name_start
        .checked_add(l_name)
        .filter(|&e| e <= cd_start)
        .ok_or_else(|| "invalid_zip".to_owned())?;
    if bytes.get(l_name_start..l_name_end) != Some(entry.name.as_bytes()) {
        return Err("invalid_zip".to_owned());
    }
    let start = l_name_end
        .checked_add(l_extra)
        .ok_or_else(|| "invalid_zip".to_owned())?;
    let end = start
        .checked_add(usize::try_from(entry.comp_size).map_err(|_| "invalid_zip".to_owned())?)
        .filter(|&e| e <= cd_start)
        .ok_or_else(|| "invalid_zip".to_owned())?;
    let slice = &bytes[start..end];
    let entry_limit = MAX_XML_ENTRY_BYTES.min(*remaining_budget);
    let raw = match entry.method {
        0 => {
            if entry.comp_size != entry.uncomp_size {
                return Err("invalid_zip".to_owned());
            }
            if slice.len() > entry_limit {
                let err = if slice.len() > *remaining_budget {
                    "zip_workbook_too_large"
                } else {
                    "zip_entry_too_large"
                };
                return Err(err.to_owned());
            }
            slice.to_vec()
        }
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(slice, entry_limit).map_err(
            |_| {
                if *remaining_budget < MAX_XML_ENTRY_BYTES {
                    "zip_workbook_too_large".to_owned()
                } else {
                    "xlsx_inflate_error".to_owned()
                }
            },
        )?,
        _ => return Err("unsupported_zip_method".to_owned()),
    };
    *remaining_budget = remaining_budget.saturating_sub(raw.len());
    String::from_utf8(raw).map_err(|_| "invalid_utf8".to_owned())
}
