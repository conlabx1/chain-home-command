use serde_json::{Map, Value};

fn rename(table: &mut Map<String, Value>, old: &str, new: &str) {
    if let Some(value) = table.remove(old) {
        table.entry(new).or_insert(value);
    }
}

pub(super) fn legacy(mut value: Value) -> Value {
    if let Some(root) = value.as_object_mut() {
        for (old, new) in [
            ("autoDetect", "auto_detect"),
            ("registeredProjects", "registered_projects"),
            ("botHomeProjects", "bot_home_projects"),
            ("exemptPaths", "exempt_paths"),
            ("protectedPaths", "protected_paths"),
            ("workspacesRoots", "workspaces_roots"),
        ] {
            rename(root, old, new);
        }
        if let Some(path) = root.remove("orcaWorkspacesRoot") {
            if let Some(paths) = root
                .entry("workspaces_roots")
                .or_insert_with(|| Value::Array(vec![]))
                .as_array_mut()
            {
                if path.is_string() {
                    paths.push(path);
                }
            }
        }
        if let Some(auto) = root.get_mut("auto_detect").and_then(Value::as_object_mut) {
            for (old, new) in [
                ("minGitTrackedFiles", "min_git_tracked_files"),
                ("markerFiles", "marker_files"),
                ("optOutMarkerFiles", "opt_out_marker_files"),
            ] {
                rename(auto, old, new);
            }
            auto.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "enabled" | "min_git_tracked_files" | "marker_files" | "opt_out_marker_files"
                )
            });
        }
        for (key, identity) in [
            ("registered_projects", "name"),
            ("bot_home_projects", "path"),
        ] {
            if let Some(Value::Array(entries)) = root.get(key) {
                let mut indexed = Map::new();
                for entry in entries {
                    let Some(name) = entry.get(identity).and_then(Value::as_str) else {
                        return value;
                    };
                    let project = if key == "bot_home_projects" {
                        entry["project"].clone()
                    } else {
                        entry.clone()
                    };
                    indexed.insert(name.to_owned(), project);
                }
                root.insert(key.to_owned(), Value::Object(indexed));
            }
        }
        if let Some(projects) = root
            .get_mut("registered_projects")
            .and_then(Value::as_object_mut)
        {
            for project in projects.values_mut() {
                if let Some(table) = project.as_object_mut() {
                    rename(table, "worktreeNames", "worktree_names");
                    if let Some(path) = table.remove("path") {
                        table
                            .entry("paths")
                            .or_insert_with(|| Value::Array(vec![path]));
                    }
                } else if project.is_string() {
                    *project = serde_json::json!({"paths":[project.take()]});
                } else if project.is_array() {
                    *project = serde_json::json!({"paths": project.take()});
                }
            }
        }
        if let Some(paths) = root
            .get_mut("protected_paths")
            .and_then(Value::as_array_mut)
        {
            for p in paths.iter_mut().filter_map(Value::as_object_mut) {
                rename(p, "allowExceptions", "allow_exceptions");
                p.retain(|k, _| matches!(k.as_str(), "path" | "allow_exceptions"));
            }
        }
    }
    value
}
