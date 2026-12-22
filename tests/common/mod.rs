#![allow(dead_code)]

use serde_json::{json, Map as JsonMap, Value};
use std::collections::BTreeMap;

/// Build a complete, explicit 14-field classification JSON object from a partial
/// map of known logical values (every remaining dimension is explicitly `"unknown"`).
/// If any key/value is invalid or reserved, passes it through inside the classification
/// object so negative admission tests still exercise the runtime validator.
pub fn explicit_classification_from_obj(known_obj: Option<&JsonMap<String, Value>>) -> Value {
    let mut known_u8: BTreeMap<String, u8> = BTreeMap::new();
    let mut raw_passthrough: Vec<(String, Value)> = Vec::new();
    if let Some(map) = known_obj {
        for (k, v) in map {
            if let Some(n) = v.as_u64().and_then(|x| u8::try_from(x).ok()) {
                known_u8.insert(k.clone(), n);
            } else {
                raw_passthrough.push((k.clone(), v.clone()));
            }
        }
    }
    let mut form = match memoria::schema::explicit_form_from_logical_map(&known_u8) {
        Ok(f) => f,
        Err(_) => {
            let mut f = memoria::schema::ValidatedClassification::all_unknown().to_form_json();
            if let Some(fields) = f.get_mut("fields").and_then(Value::as_object_mut) {
                for (k, v) in known_u8 {
                    fields.insert(k, json!(v));
                }
            }
            f
        }
    };
    if !raw_passthrough.is_empty() {
        if let Some(fields) = form.get_mut("fields").and_then(Value::as_object_mut) {
            for (k, v) in raw_passthrough {
                fields.insert(k, v);
            }
        }
    }
    form
}

/// Upgrade pre-#186 test fixture JSON payloads for `capture`, `remember`, and `revise`
/// to supply complete 14-field `classification` forms (with explicit `"unknown"` for
/// unassessed dimensions) when `classification` is not already present.
pub fn upgrade_write_fixture(args: &[&str], input: &Value) -> Value {
    let mut cmd: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--store" {
            i += 2;
            continue;
        }
        if args[i].starts_with("--") {
            i += 1;
            continue;
        }
        cmd = Some(args[i]);
        break;
    }
    let Some(cmd) = cmd else {
        return input.clone();
    };
    let mut out = input.clone();
    match cmd {
        "capture" => {
            if let Some(nodes) = out.get_mut("nodes").and_then(Value::as_array_mut) {
                for node in nodes {
                    if let Some(obj) = node.as_object_mut() {
                        if !obj.contains_key("classification") {
                            let meta_opt = obj
                                .remove("metadata")
                                .and_then(|v| v.as_object().cloned());
                            let form = explicit_classification_from_obj(meta_opt.as_ref());
                            obj.insert("classification".to_string(), form);
                        }
                    }
                }
            }
        }
        "remember" | "revise" => {
            if let Some(obj) = out.as_object_mut() {
                if !obj.contains_key("classification") {
                    let mut known = JsonMap::new();
                    for key in ["importance", "confidence", "durability", "sensitivity"] {
                        if let Some(v) = obj.remove(key) {
                            if !v.is_null() {
                                known.insert(key.to_string(), v);
                            }
                        }
                    }
                    let form = explicit_classification_from_obj(if known.is_empty() {
                        None
                    } else {
                        Some(&known)
                    });
                    obj.insert("classification".to_string(), form);
                }
            }
        }
        _ => {}
    }
    out
}

pub fn upgrade_write_fixture_str(args: &[&str], raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => serde_json::to_string(&upgrade_write_fixture(args, &v)).unwrap(),
        Err(_) => raw.to_string(),
    }
}
