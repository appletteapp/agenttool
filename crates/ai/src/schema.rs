//! A validator for the one JSON Schema subset our schema files use. Every
//! provider's structured-output mode accepts this subset (Anthropic and
//! OpenAI strict mode need every object closed and every property required;
//! none of them enforce length or numeric limits). `check_subset` fails on any
//! other keyword, so a schema can't silently use something unvalidated here.
//!
//! Supported: `type` (a name or a list of names), `properties`, `required`,
//! `additionalProperties: false`, `items`, `enum`, `description`.

use serde_json::Value;

const KEYWORDS: [&str; 7] = [
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "description",
];

/// Checks that `schema` stays inside the subset: closed objects, all
/// properties required, known keywords only.
pub fn check_subset(schema: &Value) -> Result<(), String> {
    check_subset_at(schema, "$")
}

fn check_subset_at(s: &Value, path: &str) -> Result<(), String> {
    let obj = s.as_object().ok_or_else(|| format!("{path}: not an object"))?;
    for k in obj.keys() {
        if !KEYWORDS.contains(&k.as_str()) {
            return Err(format!("{path}: unsupported keyword {k}"));
        }
    }
    let types = types(s);
    if types.is_empty() && !obj.contains_key("enum") {
        return Err(format!("{path}: no type"));
    }
    if types.contains(&"object") {
        if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err(format!("{path}: objects must set additionalProperties: false"));
        }
        let props = obj
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{path}: object without properties"))?;
        let required: Vec<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for (name, sub) in props {
            if !required.contains(&name.as_str()) {
                return Err(format!("{path}.{name}: every property must be required"));
            }
            check_subset_at(sub, &format!("{path}.{name}"))?;
        }
    }
    if types.contains(&"array") {
        let items = obj
            .get("items")
            .ok_or_else(|| format!("{path}: array without items"))?;
        check_subset_at(items, &format!("{path}[]"))?;
    }
    Ok(())
}

fn types(s: &Value) -> Vec<&str> {
    match s.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

/// Validates `v` against `schema`. The error names the first failing path,
/// short enough to send back to the model on a retry.
pub fn validate(schema: &Value, v: &Value) -> Result<(), String> {
    validate_at(schema, v, "$")
}

fn validate_at(s: &Value, v: &Value, path: &str) -> Result<(), String> {
    let ts = types(s);
    if !ts.is_empty() && !ts.iter().any(|t| type_ok(t, v)) {
        return Err(format!("{path} must be {}", ts.join(" or ")));
    }
    if let Some(allowed) = s.get("enum").and_then(Value::as_array)
        && !allowed.contains(v)
    {
        return Err(format!("{path} must be one of {}", Value::Array(allowed.clone())));
    }
    if let (Some(obj), Some(props)) = (v.as_object(), s.get("properties").and_then(Value::as_object)) {
        for k in obj.keys() {
            if !props.contains_key(k) {
                // Not the property's name: it's model-chosen text, and this
                // message goes back to the model outside the fence.
                let _ = k;
                return Err(format!("{path} has a property the schema doesn't allow"));
            }
        }
        for (k, sub) in props {
            match obj.get(k) {
                Some(child) => validate_at(sub, child, &format!("{path}.{k}"))?,
                None => return Err(format!("{path} is missing {k}")),
            }
        }
    }
    if let (Some(arr), Some(items)) = (v.as_array(), s.get("items")) {
        for (i, child) in arr.iter().enumerate() {
            validate_at(items, child, &format!("{path}[{i}]"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::json;

    use super::*;

    fn schema() -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["a", "b", "c"],
            "properties": {
                "a": {"type": "string"},
                "b": {"type": ["string", "null"]},
                "c": {"type": "array", "items": {"type": "string", "enum": ["x", "y"]}}
            }
        })
    }

    #[test]
    fn valid_and_invalid_values() {
        let s = schema();
        check_subset(&s).unwrap();
        assert!(validate(&s, &json!({"a": "1", "b": null, "c": ["x"]})).is_ok());
        assert!(validate(&s, &json!({"a": 1, "b": null, "c": []})).is_err());
        assert!(validate(&s, &json!({"a": "1", "c": []})).is_err(), "missing b");
        assert!(validate(&s, &json!({"a": "1", "b": null, "c": [], "d": 1})).is_err());
        assert!(validate(&s, &json!({"a": "1", "b": null, "c": ["z"]})).is_err());
        assert!(validate(&s, &json!([])).is_err());
    }

    #[test]
    fn subset_refuses_open_objects_optional_fields_and_unknown_keywords() {
        assert!(check_subset(&json!({"type": "object", "properties": {}})).is_err());
        assert!(
            check_subset(&json!({"type": "object", "additionalProperties": false,
                "properties": {"a": {"type": "string"}}, "required": []}))
            .is_err()
        );
        assert!(check_subset(&json!({"type": "string", "maxLength": 3})).is_err());
    }
}
