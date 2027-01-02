use super::{ControlError, ControlRequest, Result};
use crate::config::ChainHomeConfig;
use std::ops::Range;
use toml_edit::{ImDocument, Table};

fn invalid(msg: impl ToString) -> ControlError {
    ControlError::InvalidData(msg.to_string())
}

fn assignment(raw: &str, table: &Table, key: &str) -> Result<Range<usize>> {
    let bad = || invalid(format!("expected bare single-line assignment for '{key}'"));
    let name = table.key(key).and_then(|k| k.span()).ok_or_else(bad)?;
    let span = table.get(key).and_then(|v| v.span()).ok_or_else(bad)?;
    let equals = raw.get(name.end..span.start).ok_or_else(bad)?;
    if table.is_implicit() || raw.get(name) != Some(key) || equals.trim_matches([' ', '\t']) != "="
    {
        return Err(bad());
    }
    Ok(span)
}

fn model_span(raw: &str, root: &Table, name: &str) -> Result<(Range<usize>, char)> {
    let table = root
        .get("engines")
        .and_then(|e| e.get(name))
        .and_then(|t| t.as_table())
        .ok_or_else(|| invalid(format!("missing [engines.{name}] section in local.toml")))?;
    let span = assignment(raw, table, "model")?;
    let value = raw
        .get(span.clone())
        .ok_or_else(|| invalid("invalid model span"))?;
    let quote = value.chars().next().ok_or_else(|| invalid("empty model"))?;
    if !matches!(quote, '\'' | '"')
        || !value.ends_with(quote)
        || value.contains(['\n', '\r'])
        || value.starts_with(&quote.to_string().repeat(3))
    {
        return Err(invalid("expected single-line quoted model"));
    }
    Ok((span, quote))
}

pub(super) fn editable(raw: &str, names: [&str; 2]) -> [bool; 2] {
    let Ok(doc) = ImDocument::parse(raw) else {
        return [false; 2];
    };
    if toml::from_str::<toml::Value>(raw).is_err() {
        return [false; 2];
    }
    names.map(|name| model_span(raw, doc.as_table(), name).is_ok())
}

type Edit = (Range<usize>, String);
fn quota_edits(raw: &str, root: &Table, req: &ControlRequest) -> Result<Vec<Edit>> {
    let nl = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut edits = Vec::new();
    let mut missing = Vec::new();
    let table = match root.get("quota") {
        None => None,
        Some(item) => Some(
            item.as_table()
                .filter(|t| !t.is_implicit())
                .ok_or_else(|| invalid("[quota] must be an explicit TOML table"))?,
        ),
    };
    for (key, value) in req.probes() {
        if let Some(t) = table.filter(|t| t.contains_key(key)) {
            let span = assignment(raw, t, key)?;
            if !matches!(raw.get(span.clone()), Some("true" | "false")) {
                return Err(invalid("quota probe must be a boolean"));
            }
            edits.push((span, value.to_string()));
        } else {
            missing.push(format!("{key} = {value}"));
        }
    }
    if missing.is_empty() {
        return Ok(edits);
    }
    // Insert after the last direct value, before any nested tables.
    let pos = if let Some(t) = table {
        let anchor = t
            .iter()
            .filter(|(_, v)| !v.is_table() && !v.is_array_of_tables())
            .filter_map(|(_, v)| v.span().map(|s| s.end))
            .max()
            .or_else(|| t.span().map(|s| s.start))
            .ok_or_else(|| invalid("missing quota span"))?;
        raw[anchor..]
            .find('\n')
            .map_or(raw.len(), |i| anchor + i + 1)
    } else {
        raw.len()
    };
    let mut block = String::new();
    if pos > 0 && !raw[..pos].ends_with('\n') {
        block.push_str(nl);
    }
    if table.is_none() {
        if !raw.is_empty() && !raw.ends_with("\n\n") && !raw.ends_with("\r\n\r\n") {
            block.push_str(nl);
        }
        block.push_str("[quota]");
        block.push_str(nl);
    }
    block.push_str(&missing.join(nl));
    if pos < raw.len() || raw.is_empty() || raw.ends_with('\n') {
        block.push_str(nl);
    }
    edits.push((pos..pos, block));
    Ok(edits)
}

pub(super) fn edit(raw: &str, req: &ControlRequest) -> Result<(String, ChainHomeConfig)> {
    let doc = ImDocument::parse(raw).map_err(invalid)?;
    let root = doc.as_table();
    let mut edits = match req {
        ControlRequest::SetEngineModel { model, .. } => req
            .engines()
            .map(|name| {
                let (span, q) = model_span(raw, root, name)?;
                Ok((span, format!("{q}{model}{q}")))
            })
            .collect::<Result<Vec<_>>>()?,
        ControlRequest::SetQuotaProbes { .. } => quota_edits(raw, root, req)?,
    };
    edits.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
    let mut updated = raw.to_owned();
    let mut end = raw.len();
    for (span, value) in edits {
        if span.end > end {
            return Err(invalid("overlapping edit ranges"));
        }
        end = span.start;
        updated.replace_range(span, &value);
    }
    let cfg = verify(raw, &updated, req)?;
    Ok((updated, cfg))
}

// Independently replay only the requested fields in the parsed TOML tree.
pub(super) fn verify(raw: &str, updated: &str, req: &ControlRequest) -> Result<ChainHomeConfig> {
    let mut expected: toml::Value = toml::from_str(raw).map_err(invalid)?;
    let actual: toml::Value = toml::from_str(updated).map_err(invalid)?;
    let _: ChainHomeConfig = toml::from_str(raw).map_err(invalid)?;
    let cfg: ChainHomeConfig = toml::from_str(updated).map_err(invalid)?;
    if let ControlRequest::SetEngineModel { model, .. } = req {
        for name in req.engines() {
            let field = expected
                .get_mut("engines")
                .and_then(|e| e.get_mut(name))
                .and_then(|t| t.get_mut("model"))
                .ok_or_else(|| invalid("missing engine model"))?;
            *field = toml::Value::String(model.clone());
        }
    } else {
        let quota = expected
            .as_table_mut()
            .ok_or_else(|| invalid("invalid root"))?
            .entry("quota")
            .or_insert_with(|| toml::Value::Table(Default::default()))
            .as_table_mut()
            .ok_or_else(|| invalid("invalid quota"))?;
        for (k, v) in req.probes() {
            quota.insert(k.into(), v.into());
        }
    }
    if !toml_values_eq(&expected, &actual) {
        return Err(invalid("structural immutability invariant failed"));
    }
    Ok(cfg)
}

fn toml_values_eq(a: &toml::Value, b: &toml::Value) -> bool {
    match (a, b) {
        (toml::Value::String(x), toml::Value::String(y)) => x == y,
        (toml::Value::Integer(x), toml::Value::Integer(y)) => x == y,
        (toml::Value::Float(x), toml::Value::Float(y)) => (x.is_nan() && y.is_nan()) || x == y,
        (toml::Value::Boolean(x), toml::Value::Boolean(y)) => x == y,
        (toml::Value::Datetime(x), toml::Value::Datetime(y)) => x == y,
        (toml::Value::Array(x), toml::Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(l, r)| toml_values_eq(l, r))
        }
        (toml::Value::Table(x), toml::Value::Table(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, lv)| y.get(k).is_some_and(|rv| toml_values_eq(lv, rv)))
        }
        _ => false,
    }
}
