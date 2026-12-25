const PS_PATH_FLAGS: [&str; 4] = ["-path", "-literalpath", "-filepath", "-destination"];
const PS_VALUE_FLAGS: [&str; 16] = [
    "-value",
    "-encoding",
    "-itemtype",
    "-filter",
    "-include",
    "-exclude",
    "-stream",
    "-delimiter",
    "-width",
    "-name",
    "-credential",
    "-erroraction",
    "-warningaction",
    "-outvariable",
    "-outbuffer",
    "-pipelinevariable",
];

/// Splits PowerShell arguments into lowercased value-taking flags and positional arguments.
fn powershell_args(args: &[String]) -> (Vec<(String, &str)>, Vec<&str>) {
    let mut named = vec![];
    let mut positional = vec![];
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if !arg.starts_with('-') {
            positional.push(arg);
            continue;
        }
        let (flag, inline) = match arg.split_once([':', '=']) {
            Some((flag, value)) => (flag, Some(value)),
            None => (arg, None),
        };
        let flag = flag.to_ascii_lowercase();
        if !PS_PATH_FLAGS.contains(&flag.as_str()) && !PS_VALUE_FLAGS.contains(&flag.as_str()) {
            continue;
        }
        let value = inline.or_else(|| args.get(i).map(String::as_str));
        if inline.is_none() {
            i += 1;
        }
        if let Some(value) = value {
            named.push((flag, value));
        }
    }
    (named, positional)
}

pub(super) fn powershell_write_targets<'a>(cmd: &str, args: &'a [String]) -> Option<Vec<&'a str>> {
    let (named, positional) = powershell_args(args);
    // Shared aliases with Unix options need file_command's operand and target-directory rules.
    if matches!(cmd, "cp" | "mv" | "rm")
        && named.is_empty()
        && args.iter().any(|arg| arg.starts_with('-'))
    {
        return None;
    }
    let flags = |names: &[&str]| -> Vec<&'a str> {
        named
            .iter()
            .filter(|(flag, _)| names.contains(&flag.as_str()))
            .map(|(_, value)| *value)
            .collect()
    };
    let mut targets = match cmd {
        "set-content" | "sc" | "add-content" | "ac" | "out-file" | "new-item" | "ni" => {
            let mut target = flags(&["-path", "-literalpath", "-filepath"]);
            if target.is_empty() && matches!(cmd, "new-item" | "ni") {
                target = flags(&["-name"]);
            }
            target.truncate(1);
            if target.is_empty() {
                target.extend(positional.first());
            }
            target
        }
        "copy-item" | "cp" | "cpi" => {
            let mut target = flags(&["-destination"]);
            target.truncate(1);
            if target.is_empty() {
                if !flags(&["-path", "-literalpath"]).is_empty() {
                    target.extend(positional.first());
                } else if positional.len() >= 2 {
                    target.extend(positional.last());
                }
            }
            target
        }
        "move-item" | "mv" | "mi" => {
            let mut target = flags(&["-path", "-literalpath", "-destination"]);
            target.extend(positional);
            target
        }
        "remove-item" | "rm" | "ri" | "del" | "erase" | "rd" => {
            let mut target = flags(&["-path", "-literalpath"]);
            target.extend(positional);
            target
        }
        _ => return None,
    };
    if targets.is_empty() {
        targets.push(".");
    }
    Some(targets)
}

pub(super) fn powershell_delete_targets<'a>(cmd: &str, args: &'a [String]) -> Option<Vec<&'a str>> {
    if !matches!(cmd, "remove-item" | "ri" | "del" | "erase" | "rd") {
        return None;
    }
    let (named, positional) = powershell_args(args);
    let mut target: Vec<&'a str> = named
        .iter()
        .filter(|(flag, _)| matches!(flag.as_str(), "-path" | "-literalpath"))
        .map(|(_, value)| *value)
        .collect();
    target.extend(positional);
    Some(target)
}
