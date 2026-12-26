pub(super) enum XmlToken<'a> {
    Start {
        name: &'a str,
        attrs: &'a str,
        self_closing: bool,
    },
    End(&'a str),
    Text(&'a str),
}

pub(super) fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(end) = after.find(';').filter(|&idx| idx <= 16) else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                .ok()
                .and_then(char::from_u32),
            s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn local_name(raw: &str) -> &str {
    raw.rsplit_once(':').map_or(raw, |(_, name)| name)
}

pub(super) fn xml_attr(attrs: &str, target: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = &attrs[val_start..i];
        if i < bytes.len() {
            i += 1;
        }
        if name == target || (!target.contains(':') && local_name(name) == target) {
            return Some(decode_xml_entities(val));
        }
    }
    None
}

pub(super) fn next_xml_token<'a>(xml: &'a str, pos: &mut usize) -> Option<XmlToken<'a>> {
    while *pos < xml.len() {
        let rest = &xml[*pos..];
        if !rest.starts_with('<') {
            let end = rest.find('<').unwrap_or(rest.len());
            *pos += end;
            return Some(XmlToken::Text(&rest[..end]));
        }
        if rest.starts_with("<!--") {
            let end = rest.find("-->").map_or(rest.len(), |i| i + 3);
            *pos += end;
            continue;
        }
        if let Some(stripped) = rest.strip_prefix("<![CDATA[") {
            let inner_end = stripped.find("]]>").unwrap_or(stripped.len());
            let text = &stripped[..inner_end];
            *pos += (9 + inner_end + 3).min(rest.len());
            return Some(XmlToken::Text(text));
        }
        if rest.starts_with("<?") {
            let end = rest.find("?>").map_or(rest.len(), |i| i + 2);
            *pos += end;
            continue;
        }
        let bytes = rest.as_bytes();
        let mut i = 1usize;
        let mut quote = 0u8;
        while i < bytes.len() {
            let b = bytes[i];
            if quote != 0 {
                if b == quote {
                    quote = 0;
                }
            } else if b == b'"' || b == b'\'' {
                quote = b;
            } else if b == b'>' {
                break;
            }
            i += 1;
        }
        let tag_body = &rest[1..i];
        *pos += (i + 1).min(rest.len());
        if tag_body.starts_with('!') {
            continue;
        }
        if let Some(end_raw) = tag_body.strip_prefix('/') {
            let name = end_raw.split_whitespace().next().unwrap_or_default();
            return Some(XmlToken::End(local_name(name)));
        }
        let trimmed = tag_body.trim_end();
        let (content, self_closing) = match trimmed.strip_suffix('/') {
            Some(c) => (c.trim_end(), true),
            None => (trimmed, false),
        };
        let split = content
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(content.len());
        let name = local_name(&content[..split]);
        let attrs = &content[split..];
        return Some(XmlToken::Start {
            name,
            attrs,
            self_closing,
        });
    }
    None
}
