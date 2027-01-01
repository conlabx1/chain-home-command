use super::{ControlError, ControlRequest, FALLBACK_API_ENGINE};
use crate::config::ChainHomeConfig;
use std::ops::Range;

fn after_line(raw: &str, offset: usize) -> usize {
    raw[offset..]
        .find('\n')
        .map_or(raw.len(), |i| offset + i + 1)
}

fn detect_newline(raw: &str) -> &'static str {
    if raw.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn find_single_line_string_span(
    raw: &str,
    table: &toml_edit::Table,
    key: &str,
) -> Result<Range<usize>, ControlError> {
    if table.is_implicit() {
        return Err(ControlError::InvalidData(format!(
            "section containing '{key}' must be an explicit TOML table"
        )));
    }
    let item = table
        .get(key)
        .ok_or_else(|| ControlError::InvalidData(format!("missing '{key}' key")))?;
    if item.as_str().is_none() {
        return Err(ControlError::InvalidData(format!(
            "'{key}' must be a string"
        )));
    }
    let key_span = table
        .key(key)
        .and_then(|k| k.span())
        .ok_or_else(|| ControlError::InvalidData(format!("missing span for key '{key}'")))?;
    let val_span = item
        .span()
        .ok_or_else(|| ControlError::InvalidData(format!("missing span for value '{key}'")))?;
    if raw.get(key_span.clone()) != Some(key)
        || raw.get(key_span.end..val_span.start).map(str::trim) != Some("=")
    {
        return Err(ControlError::InvalidData(format!(
            "expected bare single-line assignment for '{key}'"
        )));
    }
    let val_raw = raw
        .get(val_span.clone())
        .ok_or_else(|| ControlError::InvalidData(format!("invalid span for '{key}'")))?;
    if val_raw.starts_with("\"\"\"")
        || val_raw.starts_with("'''")
        || val_raw.contains('\n')
        || val_raw.contains('\r')
    {
        return Err(ControlError::InvalidData(format!(
            "'{key}' must be on a single quoted line"
        )));
    }
    let is_double = val_raw.len() >= 2 && val_raw.starts_with('"') && val_raw.ends_with('"');
    let is_single = val_raw.len() >= 2 && val_raw.starts_with('\'') && val_raw.ends_with('\'');
    if !is_double && !is_single {
        return Err(ControlError::InvalidData(format!(
            "'{key}' must be a single-line quoted string"
        )));
    }
    Ok(val_span)
}

fn find_single_line_bool_span(
    raw: &str,
    table: &toml_edit::Table,
    key: &str,
) -> Result<Range<usize>, ControlError> {
    let item = table
        .get(key)
        .ok_or_else(|| ControlError::InvalidData(format!("missing '{key}' key")))?;
    if item.as_bool().is_none() {
        return Err(ControlError::InvalidData(format!(
            "'{key}' must be a boolean"
        )));
    }
    let key_span = table
        .key(key)
        .and_then(|k| k.span())
        .ok_or_else(|| ControlError::InvalidData(format!("missing span for key '{key}'")))?;
    let val_span = item
        .span()
        .ok_or_else(|| ControlError::InvalidData(format!("missing span for value '{key}'")))?;
    if raw.get(key_span.clone()) != Some(key)
        || raw.get(key_span.end..val_span.start).map(str::trim) != Some("=")
    {
        return Err(ControlError::InvalidData(format!(
            "expected bare single-line assignment for '{key}'"
        )));
    }
    let val_raw = raw
        .get(val_span.clone())
        .ok_or_else(|| ControlError::InvalidData(format!("invalid span for '{key}'")))?;
    if val_raw != "true" && val_raw != "false" {
        return Err(ControlError::InvalidData(format!(
            "'{key}' must be a single-line boolean literal"
        )));
    }
    Ok(val_span)
}

fn apply_span_edits(
    raw: &str,
    mut edits: Vec<(Range<usize>, String)>,
) -> Result<String, ControlError> {
    edits.sort_by(|a, b| b.0.start.cmp(&a.0.start).then(b.0.end.cmp(&a.0.end)));
    for pair in edits.windows(2) {
        if pair[0].0.start < pair[1].0.end {
            return Err(ControlError::InvalidData(
                "overlapping TOML edit ranges".into(),
            ));
        }
    }
    let mut updated = raw.to_owned();
    for (range, replacement) in edits {
        updated.replace_range(range, &replacement);
    }
    Ok(updated)
}

pub(super) struct TomlEditResult {
    pub(super) updated: String,
    pub(super) synced_api_fallback: bool,
}

pub(super) fn edit_local_toml(
    raw_before: &str,
    req: &ControlRequest,
) -> Result<TomlEditResult, ControlError> {
    // Reject invalid TOML, duplicate keys, and duplicate tables up front.
    let _: toml::Value = toml::from_str(raw_before)
        .map_err(|e| ControlError::InvalidData(format!("invalid local.toml: {e}")))?;
    let doc = toml_edit::ImDocument::parse(raw_before)
        .map_err(|e| ControlError::InvalidData(format!("failed to parse local.toml: {e}")))?;
    let root = doc.as_table();

    match req {
        ControlRequest::SetEngineModel {
            engine,
            model,
            sync_api_fallback,
            ..
        } => {
            let engines_tbl = root
                .get("engines")
                .and_then(|item| item.as_table())
                .ok_or_else(|| {
                    ControlError::InvalidData("missing [engines] section in local.toml".into())
                })?;
            let target_tbl = engines_tbl
                .get(engine)
                .and_then(|item| item.as_table())
                .ok_or_else(|| {
                    ControlError::InvalidData(format!(
                        "missing [engines.{engine}] section in local.toml"
                    ))
                })?;
            let mut edits = Vec::new();
            let primary_span = find_single_line_string_span(raw_before, target_tbl, "model")?;
            edits.push((primary_span, format!("\"{model}\"")));

            let mut synced_api_fallback = false;
            if *sync_api_fallback {
                if let Some(api_item) = engines_tbl.get(FALLBACK_API_ENGINE) {
                    let api_tbl = api_item.as_table().ok_or_else(|| {
                        ControlError::InvalidData(format!(
                            "[engines.{FALLBACK_API_ENGINE}] must be an explicit TOML table"
                        ))
                    })?;
                    let api_span = find_single_line_string_span(raw_before, api_tbl, "model")?;
                    edits.push((api_span, format!("\"{model}\"")));
                    synced_api_fallback = true;
                }
            }
            let updated = apply_span_edits(raw_before, edits)?;
            Ok(TomlEditResult {
                updated,
                synced_api_fallback,
            })
        }
        ControlRequest::SetQuotaProbes {
            disable_claude_probe,
            disable_codex_probe,
            disable_orca_quota_probe,
        } => {
            let requested: Vec<(&str, bool)> = [
                ("disable_claude_probe", *disable_claude_probe),
                ("disable_codex_probe", *disable_codex_probe),
                ("disable_orca_quota_probe", *disable_orca_quota_probe),
            ]
            .into_iter()
            .filter_map(|(k, v)| v.map(|b| (k, b)))
            .collect();
            let nl = detect_newline(raw_before);
            match root.get("quota") {
                None => {
                    let mut updated = raw_before.to_owned();
                    if !updated.is_empty() && !updated.ends_with('\n') {
                        updated.push_str(nl);
                    }
                    if !updated.is_empty()
                        && !updated.ends_with("\n\n")
                        && !updated.ends_with("\r\n\r\n")
                    {
                        updated.push_str(nl);
                    }
                    updated.push_str("[quota]");
                    updated.push_str(nl);
                    for (k, v) in requested {
                        updated.push_str(&format!("{k} = {v}{nl}"));
                    }
                    Ok(TomlEditResult {
                        updated,
                        synced_api_fallback: false,
                    })
                }
                Some(item) => {
                    let quota_tbl = item.as_table().ok_or_else(|| {
                        ControlError::InvalidData("[quota] must be an explicit TOML table".into())
                    })?;
                    if quota_tbl.is_implicit() {
                        return Err(ControlError::InvalidData(
                            "[quota] must be an explicit TOML table".into(),
                        ));
                    }
                    let mut edits = Vec::new();
                    let mut missing = Vec::new();
                    for (k, v) in requested {
                        if quota_tbl.contains_key(k) {
                            let span = find_single_line_bool_span(raw_before, quota_tbl, k)?;
                            edits.push((span, if v { "true" } else { "false" }.to_owned()));
                        } else {
                            missing.push((k, v));
                        }
                    }
                    if !missing.is_empty() {
                        let last_direct_end = quota_tbl
                            .iter()
                            .filter(|(_, v)| !v.is_table() && !v.is_array_of_tables())
                            .filter_map(|(_, v)| v.span().map(|s| s.end))
                            .max();
                        let anchor = match last_direct_end {
                            Some(end) => end,
                            None => quota_tbl.span().map(|s| s.start).ok_or_else(|| {
                                ControlError::InvalidData("missing [quota] header span".into())
                            })?,
                        };
                        let insert_pos = after_line(raw_before, anchor);
                        let mut block = String::new();
                        let needs_leading_nl =
                            insert_pos > 0 && !raw_before[..insert_pos].ends_with('\n');
                        if needs_leading_nl {
                            block.push_str(nl);
                        }
                        for (k, v) in missing {
                            block.push_str(&format!("{k} = {v}{nl}"));
                        }
                        edits.push((insert_pos..insert_pos, block));
                    }
                    let updated = apply_span_edits(raw_before, edits)?;
                    Ok(TomlEditResult {
                        updated,
                        synced_api_fallback: false,
                    })
                }
            }
        }
    }
}

fn apply_expected_mutation(
    expected: &mut toml::Value,
    req: &ControlRequest,
    synced_api_fallback: bool,
) -> Result<(), ControlError> {
    let root = expected
        .as_table_mut()
        .ok_or_else(|| ControlError::InvalidData("local.toml root must be a table".into()))?;
    match req {
        ControlRequest::SetEngineModel { engine, model, .. } => {
            let engines = root
                .get_mut("engines")
                .and_then(toml::Value::as_table_mut)
                .ok_or_else(|| ControlError::InvalidData("missing [engines] table".into()))?;
            let primary = engines
                .get_mut(engine)
                .and_then(toml::Value::as_table_mut)
                .ok_or_else(|| {
                    ControlError::InvalidData(format!("missing [engines.{engine}] table"))
                })?;
            primary.insert("model".into(), toml::Value::String(model.clone()));
            if synced_api_fallback {
                let api = engines
                    .get_mut(FALLBACK_API_ENGINE)
                    .and_then(toml::Value::as_table_mut)
                    .ok_or_else(|| {
                        ControlError::InvalidData(format!(
                            "missing [engines.{FALLBACK_API_ENGINE}] table"
                        ))
                    })?;
                api.insert("model".into(), toml::Value::String(model.clone()));
            }
            Ok(())
        }
        ControlRequest::SetQuotaProbes {
            disable_claude_probe,
            disable_codex_probe,
            disable_orca_quota_probe,
        } => {
            let quota = root
                .entry("quota")
                .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
                .as_table_mut()
                .ok_or_else(|| ControlError::InvalidData("[quota] must be a table".into()))?;
            if let Some(v) = disable_claude_probe {
                quota.insert("disable_claude_probe".into(), toml::Value::Boolean(*v));
            }
            if let Some(v) = disable_codex_probe {
                quota.insert("disable_codex_probe".into(), toml::Value::Boolean(*v));
            }
            if let Some(v) = disable_orca_quota_probe {
                quota.insert("disable_orca_quota_probe".into(), toml::Value::Boolean(*v));
            }
            Ok(())
        }
    }
}

pub(super) fn verify_structural_immutability(
    raw_before: &str,
    raw_after: &str,
    req: &ControlRequest,
    synced_api_fallback: bool,
) -> Result<(), ControlError> {
    let before_val: toml::Value = toml::from_str(raw_before)
        .map_err(|e| ControlError::InvalidData(format!("invalid local.toml before edit: {e}")))?;
    let after_val: toml::Value = toml::from_str(raw_after)
        .map_err(|e| ControlError::InvalidData(format!("invalid local.toml after edit: {e}")))?;
    let _before_cfg: ChainHomeConfig = toml::from_str(raw_before)
        .map_err(|e| ControlError::InvalidData(format!("invalid config before edit: {e}")))?;
    let _after_cfg: ChainHomeConfig = toml::from_str(raw_after)
        .map_err(|e| ControlError::InvalidData(format!("invalid config after edit: {e}")))?;

    let mut expected_val = before_val;
    apply_expected_mutation(&mut expected_val, req, synced_api_fallback)?;
    if expected_val != after_val {
        return Err(ControlError::InvalidData(
            "structural immutability invariant failed: unexpected field changed".into(),
        ));
    }
    Ok(())
}
