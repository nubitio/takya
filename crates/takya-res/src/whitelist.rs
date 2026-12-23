//! Built-in SDK keep rules plus user glob patterns.

/// Reasons recorded when a resource is preserved.
pub const REASON_MANIFEST: &str = "manifest";
pub const REASON_BUILTIN: &str = "builtin_sdk";
pub const REASON_USER: &str = "user_whitelist";
pub const REASON_COMPOSE: &str = "compose_resources";
pub const REASON_SHORT_PATH: &str = "already_short_path";
pub const REASON_NAMED_IN_CODE: &str = "named_in_code";
pub const REASON_PUBLIC: &str = "public_visibility";

const BUILTIN_NAMES: &[&str] = &[
    "google_app_id",
    "gcm_defaultSenderId",
    "default_web_client_id",
    "ga_trackingId",
    "google_api_key",
    "google_crash_reporting_api_key",
    "google_storage_bucket",
    "project_id",
    "composeResources",
];

const BUILTIN_PREFIXES: &[&str] = &[
    "firebase_",
    "com.crashlytics.",
    "com.google.firebase.",
    "common_google_play_services_",
    "fcm_",
    "androidx_",
    "abc_",
    "m3_",
    "material_",
];

/// Match `pattern` against `type/name`, `name`, or a `res/` path.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    glob_match_inner(pattern.as_bytes(), value.as_bytes())
}

fn glob_match_inner(pattern: &[u8], value: &[u8]) -> bool {
    match pattern.first() {
        None => value.is_empty(),
        Some(b'*') => {
            glob_match_inner(&pattern[1..], value)
                || (!value.is_empty() && glob_match_inner(pattern, &value[1..]))
        }
        Some(b'?') => !value.is_empty() && glob_match_inner(&pattern[1..], &value[1..]),
        Some(ch) => value.first() == Some(ch) && glob_match_inner(&pattern[1..], &value[1..]),
    }
}

/// Built-in SDK / library keep decision for an entry name.
pub fn builtin_reason(type_name: &str, entry_name: &str) -> Option<&'static str> {
    if entry_name == "composeResources" || type_name == "composeResources" {
        return Some(REASON_COMPOSE);
    }
    if BUILTIN_NAMES.contains(&entry_name) {
        return Some(REASON_BUILTIN);
    }
    if BUILTIN_PREFIXES
        .iter()
        .any(|prefix| entry_name.starts_with(prefix))
    {
        return Some(REASON_BUILTIN);
    }
    None
}

/// User whitelist: `drawable/ic_launcher*`, `raw/*`, `string/app_name`, `mipmap/*`.
pub fn user_matches(
    patterns: &[String],
    type_name: &str,
    entry_name: &str,
    path: Option<&str>,
) -> bool {
    let typed = format!("{type_name}/{entry_name}");
    patterns.iter().any(|pattern| {
        glob_match(pattern, &typed)
            || glob_match(pattern, entry_name)
            || path.is_some_and(|p| {
                glob_match(pattern, p) || glob_match(pattern, p.trim_start_matches("res/"))
            })
    })
}

/// Parse `@type/name`, `@package:type/name` or `@*package:type/name`.
pub fn parse_resource_ref(value: &str) -> Option<(String, String)> {
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix('@')?;
    if rest.starts_with("android:") || rest.contains("android:") && rest.starts_with('+') {
        // still parse; caller filters framework packages by id
    }
    let rest = rest.strip_prefix('+').unwrap_or(rest);
    let rest = rest.strip_prefix('*').unwrap_or(rest);
    let rest = rest.split_once(':').map(|(_, r)| r).unwrap_or(rest);
    let (ty, name) = rest.split_once('/')?;
    if ty.is_empty() || name.is_empty() {
        return None;
    }
    Some((ty.to_string(), name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_and_builtin_rules() {
        assert!(glob_match(
            "drawable/ic_launcher*",
            "drawable/ic_launcher_round"
        ));
        assert!(glob_match("raw/*", "raw/keep"));
        assert!(user_matches(
            &["string/app_name".into()],
            "string",
            "app_name",
            None
        ));
        assert_eq!(
            builtin_reason("string", "google_app_id"),
            Some(REASON_BUILTIN)
        );
        assert_eq!(
            builtin_reason("string", "firebase_database_url"),
            Some(REASON_BUILTIN)
        );
        assert_eq!(
            builtin_reason("string", "abc_action_bar"),
            Some(REASON_BUILTIN)
        );
        assert_eq!(
            parse_resource_ref("@mipmap/ic_launcher"),
            Some(("mipmap".into(), "ic_launcher".into()))
        );
    }
}
