use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::process;

#[derive(Clone, Deserialize)]
struct Schema {
    #[serde(default)]
    required: Vec<String>,
    #[serde(default)]
    properties: HashMap<String, String>,
}

#[derive(Clone, Deserialize)]
struct Policy {
    #[serde(default)]
    rules: Vec<PolicyRule>,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type")]
enum PolicyRule {
    #[serde(rename = "max_number")]
    MaxNumber { path: String, max: f64 },
    #[serde(rename = "deny_value")]
    DenyValue { path: String, value: Value },
}

fn main() {
    let mut schema_path: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut files: Vec<String> = Vec::new();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--schema" => schema_path = args.next(),
            "--policy" => policy_path = args.next(),
            "--file" => {
                if let Some(path) = args.next() {
                    files.push(path);
                }
            }
            _ => {
                if !arg.starts_with('-') {
                    files.push(arg);
                }
            }
        }
    }

    if files.is_empty() {
        eprintln!("no files provided. Use --file <path>");
        process::exit(1);
    }

    let schema = match schema_path {
        Some(path) => Some(load_schema(&path)),
        None => None,
    };

    let policy = match policy_path {
        Some(path) => Some(load_policy(&path)),
        None => None,
    };

    let mut failed = false;
    for path in files {
        match fs::read(&path) {
            Ok(bytes) => {
                let value = match parse_config_value(&bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("{}: {}", path, err);
                        failed = true;
                        continue;
                    }
                };

                if let Some(schema) = &schema {
                    if let Err(err) = validate_schema(schema, &value) {
                        eprintln!("{}: {}", path, err);
                        failed = true;
                    }
                }

                if let Some(policy) = &policy {
                    if let Err(err) = validate_policy(policy, &value) {
                        eprintln!("{}: {}", path, err);
                        failed = true;
                    }
                }
            }
            Err(err) => {
                eprintln!("{}: failed to read: {}", path, err);
                failed = true;
            }
        }
    }

    if failed {
        process::exit(1);
    }
}

fn load_schema(path: &str) -> Schema {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("failed to read schema {}: {}", path, err));
    serde_json::from_slice(&bytes).unwrap_or_else(|err| panic!("failed to parse schema {}: {}", path, err))
}

fn load_policy(path: &str) -> Policy {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("failed to read policy {}: {}", path, err));
    serde_json::from_slice(&bytes).unwrap_or_else(|err| panic!("failed to parse policy {}: {}", path, err))
}

fn parse_config_value(bytes: &[u8]) -> Result<Value, String> {
    if let Ok(value) = serde_json::from_slice::<Value>(bytes) {
        return Ok(value);
    }
    if let Ok(value) = serde_yaml::from_slice::<Value>(bytes) {
        return Ok(value);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "config must be UTF-8".to_string())?;
    let toml_value: toml::Value = toml::from_str(text).map_err(|_| "invalid JSON/YAML/TOML content".to_string())?;
    serde_json::to_value(toml_value).map_err(|_| "invalid TOML content".to_string())
}

fn validate_schema(schema: &Schema, value: &Value) -> Result<(), String> {
    let mut errors = Vec::new();

    for path in &schema.required {
        if get_value_at_path(value, path).is_none() {
            errors.push(format!("missing required field: {}", path));
        }
    }

    for (path, expected) in &schema.properties {
        if let Some(actual) = get_value_at_path(value, path) {
            if !matches_type(actual, expected) {
                errors.push(format!(
                    "field {} expected {}, got {}",
                    path,
                    expected,
                    json_type(actual)
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("schema validation failed: {}", errors.join("; ")))
    }
}

fn validate_policy(policy: &Policy, value: &Value) -> Result<(), String> {
    let mut errors = Vec::new();
    for rule in &policy.rules {
        match rule {
            PolicyRule::MaxNumber { path, max } => {
                if let Some(current) = get_value_at_path(value, path) {
                    if let Some(number) = current.as_f64() {
                        if number > *max {
                            errors.push(format!("policy violation: {} > {} at {}", number, max, path));
                        }
                    } else {
                        errors.push(format!("policy violation: {} is not a number", path));
                    }
                }
            }
            PolicyRule::DenyValue { path, value: denied } => {
                if let Some(current) = get_value_at_path(value, path) {
                    if current == denied {
                        errors.push(format!("policy violation: {} equals denied value", path));
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("policy validation failed: {}", errors.join("; ")))
    }
}

fn get_value_at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = value;
    for segment in path.split('.') {
        match current {
            Value::Object(map) => {
                current = map.get(segment)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        _ => false,
    }
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
