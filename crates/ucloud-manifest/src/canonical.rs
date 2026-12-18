use serde::Serialize;
use serde_json::Value;

use crate::ManifestError;

/// Serializes any JSON-serializable value into RFC 8785 Canonical JSON (JCS).
///
/// Object keys are sorted lexicographically by UTF-16 code units (equivalent
/// to UTF-8 order for ASCII keys) with no extraneous whitespace.
pub fn to_canonical_json<T: Serialize>(
    value: &T,
) -> Result<String, ManifestError> {
    let json = serde_json::to_value(value)
        .map_err(|e| ManifestError::Serialization(e.to_string()))?;
    let mut out = String::new();
    write_canonical_value(&json, &mut out)?;
    Ok(out)
}

fn write_canonical_value(
    value: &Value,
    out: &mut String,
) -> Result<(), ManifestError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let formatted = serde_json::to_string(n)
                .map_err(|e| ManifestError::Serialization(e.to_string()))?;
            out.push_str(&formatted);
        }
        Value::String(s) => {
            let formatted = serde_json::to_string(s)
                .map_err(|e| ManifestError::Serialization(e.to_string()))?;
            out.push_str(&formatted);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| compare_utf16(a, b));
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let key_json = serde_json::to_string(k).map_err(|e| {
                    ManifestError::Serialization(e.to_string())
                })?;
                out.push_str(&key_json);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn compare_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sorts_nested_keys_deterministically() {
        let a = json!({"z": 1, "a": {"d": true, "b": [3, 2, 1]}});
        let b = json!({"a": {"b": [3, 2, 1], "d": true}, "z": 1});
        let ca = to_canonical_json(&a).unwrap();
        let cb = to_canonical_json(&b).unwrap();
        assert_eq!(ca, cb);
        assert_eq!(ca, r#"{"a":{"b":[3,2,1],"d":true},"z":1}"#);
    }
}
