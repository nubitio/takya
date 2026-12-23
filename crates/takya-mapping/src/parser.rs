use std::collections::HashMap;

use crate::error::{MappingError, Result};

/// One class mapping, including fields and methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassMapping {
    pub original: String,
    pub obfuscated: String,
    pub fields: Vec<MemberMapping>,
    pub methods: Vec<MethodMapping>,
}

/// Field or generic member mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberMapping {
    pub original_name: String,
    pub obfuscated_name: String,
    pub original_type: String,
}

/// Method mapping, including optional R8 line ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodMapping {
    pub original_name: String,
    pub obfuscated_name: String,
    pub return_type: String,
    pub arguments: Vec<String>,
    pub original_start_line: Option<u32>,
    pub original_end_line: Option<u32>,
    pub obfuscated_start_line: Option<u32>,
    pub obfuscated_end_line: Option<u32>,
}

/// Parsed ProGuard/R8 `mapping.txt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappingFile {
    pub comments: Vec<String>,
    pub classes: Vec<ClassMapping>,
    original_to_obf: HashMap<String, String>,
    obf_to_original: HashMap<String, String>,
}

impl MappingFile {
    /// Resolve an original class name (`com.example.Foo`) to the obfuscated name.
    pub fn obfuscated_class(&self, original: &str) -> Option<&str> {
        self.original_to_obf.get(original).map(String::as_str)
    }

    /// Resolve an obfuscated class name (`a` or `com.example.a`) to the original name.
    pub fn original_class(&self, obfuscated: &str) -> Option<&str> {
        self.obf_to_original.get(obfuscated).map(String::as_str)
    }

    /// Convert a JVM binary name or descriptor to the original dotted class name.
    pub fn resolve_original_class(&self, name_or_descriptor: &str) -> String {
        let dotted = descriptor_to_dotted(name_or_descriptor);
        if let Some(original) = self.original_class(&dotted) {
            return original.to_string();
        }
        if self.obfuscated_class(&dotted).is_some() {
            return dotted;
        }
        dotted
    }

    /// Convert a JVM binary name or descriptor to the obfuscated dotted class name.
    pub fn resolve_obfuscated_class(&self, name_or_descriptor: &str) -> String {
        let dotted = descriptor_to_dotted(name_or_descriptor);
        if let Some(obf) = self.obfuscated_class(&dotted) {
            return obf.to_string();
        }
        dotted
    }

    fn index(&mut self) {
        self.original_to_obf.clear();
        self.obf_to_original.clear();
        for class in &self.classes {
            self.original_to_obf
                .insert(class.original.clone(), class.obfuscated.clone());
            self.obf_to_original
                .insert(class.obfuscated.clone(), class.original.clone());
        }
    }
}

/// Parse a ProGuard/R8 mapping file, including `#` comments and method line ranges.
pub fn parse_mapping(text: &str) -> Result<MappingFile> {
    let mut mapping = MappingFile::default();
    let mut current: Option<ClassMapping> = None;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        if line.trim_start().starts_with('#') {
            mapping.comments.push(line.trim().to_string());
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some(done) = current.take() {
                mapping.classes.push(done);
            }
            current = Some(parse_class_line(line, line_no)?);
            continue;
        }
        let Some(class) = current.as_mut() else {
            return Err(MappingError::Parse {
                line: line_no,
                reason: "member mapping appears before any class line".into(),
            });
        };
        let trimmed = line.trim();
        if trimmed.contains('(') {
            class.methods.push(parse_method_line(trimmed, line_no)?);
        } else {
            class.fields.push(parse_field_line(trimmed, line_no)?);
        }
    }
    if let Some(done) = current.take() {
        mapping.classes.push(done);
    }
    mapping.index();
    Ok(mapping)
}

fn parse_class_line(line: &str, line_no: usize) -> Result<ClassMapping> {
    let line = line.trim();
    let Some((left, right)) = line.split_once(" -> ") else {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "class line must contain ' -> '".into(),
        });
    };
    let obfuscated = right.trim().trim_end_matches(':').trim();
    if left.is_empty() || obfuscated.is_empty() {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "empty class name".into(),
        });
    }
    Ok(ClassMapping {
        original: left.trim().to_string(),
        obfuscated: obfuscated.to_string(),
        fields: Vec::new(),
        methods: Vec::new(),
    })
}

fn parse_field_line(line: &str, line_no: usize) -> Result<MemberMapping> {
    let Some((left, right)) = line.split_once(" -> ") else {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "field line must contain ' -> '".into(),
        });
    };
    let mut parts = left.split_whitespace();
    let original_type = parts.next().unwrap_or("").to_string();
    let original_name = parts.next().unwrap_or("").to_string();
    if original_type.is_empty() || original_name.is_empty() {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "field line must be '<type> <name> -> <obf>'".into(),
        });
    }
    Ok(MemberMapping {
        original_name,
        obfuscated_name: right.trim().to_string(),
        original_type,
    })
}

fn parse_method_line(line: &str, line_no: usize) -> Result<MethodMapping> {
    let Some((left, right)) = line.split_once(" -> ") else {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "method line must contain ' -> '".into(),
        });
    };
    let obfuscated_name = right.trim().to_string();
    let mut rest = left.trim();
    let mut obfuscated_start_line = None;
    let mut obfuscated_end_line = None;
    if let Some((start, after)) = split_leading_range(rest) {
        obfuscated_start_line = Some(start.0);
        obfuscated_end_line = Some(start.1);
        rest = after;
    }
    let Some((ret_and_name, after_args)) = rest.split_once('(') else {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "method line missing argument list".into(),
        });
    };
    let Some((args, after_close)) = after_args.split_once(')') else {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "method line missing closing ')'".into(),
        });
    };
    let mut name_parts = ret_and_name.split_whitespace();
    let return_type = name_parts.next().unwrap_or("").to_string();
    let original_name = name_parts.next().unwrap_or("").to_string();
    if return_type.is_empty() || original_name.is_empty() {
        return Err(MappingError::Parse {
            line: line_no,
            reason: "method line must include return type and name".into(),
        });
    }
    let arguments = if args.trim().is_empty() {
        Vec::new()
    } else {
        args.split(',').map(|s| s.trim().to_string()).collect()
    };
    let mut original_start_line = None;
    let mut original_end_line = None;
    let trailing = after_close.trim();
    if let Some(range) = trailing.strip_prefix(':') {
        if let Some((a, b)) = range.split_once(':') {
            original_start_line = a.parse().ok();
            original_end_line = b.parse().ok();
        }
    }
    Ok(MethodMapping {
        original_name,
        obfuscated_name,
        return_type,
        arguments,
        original_start_line,
        original_end_line,
        obfuscated_start_line,
        obfuscated_end_line,
    })
}

fn split_leading_range(text: &str) -> Option<((u32, u32), &str)> {
    let (first, rest) = text.split_once(':')?;
    let start: u32 = first.parse().ok()?;
    let (second, rest) = rest.split_once(':')?;
    let end: u32 = second.parse().ok()?;
    Some(((start, end), rest))
}

/// Convert `Lcom/example/Foo;` or `com/example/Foo` to `com.example.Foo`.
pub fn descriptor_to_dotted(name: &str) -> String {
    let trimmed = name.trim();
    let inner = if trimmed.starts_with('L') && trimmed.ends_with(';') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    inner.replace('/', ".")
}

/// Convert `com.example.Foo` to `Lcom/example/Foo;`.
pub fn dotted_to_descriptor(name: &str) -> String {
    if name.starts_with('L') && name.ends_with(';') {
        return name.to_string();
    }
    format!("L{};", name.replace('.', "/"))
}

/// Java package of a dotted or descriptor class name (`com.example` for `com.example.Foo`).
pub fn package_of(name_or_descriptor: &str) -> String {
    let dotted = descriptor_to_dotted(name_or_descriptor);
    let base = dotted.split('$').next().unwrap_or(&dotted);
    match base.rsplit_once('.') {
        Some((pkg, _)) => pkg.to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# compiler: R8
# compiler_version: 8.3.37
# min_api: 21
com.example.Secret -> a.a:
    java.lang.String token -> b
    1:3:java.lang.String leak():10:12 -> a
    void greet() -> c
com.example.Kept -> com.example.Kept:
    int value -> value
";

    #[test]
    fn parse_r8_mapping_and_resolve_both_ways() {
        let mapping = parse_mapping(SAMPLE).unwrap();
        assert_eq!(mapping.comments.len(), 3);
        assert_eq!(mapping.classes.len(), 2);
        assert_eq!(mapping.obfuscated_class("com.example.Secret"), Some("a.a"));
        assert_eq!(mapping.original_class("a.a"), Some("com.example.Secret"));
        assert_eq!(
            mapping.resolve_original_class("La/a;"),
            "com.example.Secret"
        );
        let secret = &mapping.classes[0];
        assert_eq!(secret.fields[0].obfuscated_name, "b");
        assert_eq!(secret.methods[0].original_name, "leak");
        assert_eq!(secret.methods[0].obfuscated_start_line, Some(1));
        assert_eq!(secret.methods[0].original_start_line, Some(10));
        assert_eq!(secret.methods[1].obfuscated_name, "c");
        assert_eq!(package_of("Lcom/example/Secret;"), "com.example");
    }

    #[test]
    fn parse_r8_mapping_format_2_2_metadata_and_synthesized_members() {
        let text = "\
# compiler: R8
# {\"id\":\"com.android.tools.r8.mapping\",\"version\":\"2.2\"}
_COROUTINE._BOUNDARY -> a.a:
# {\"id\":\"sourceFile\",\"fileName\":\"CoroutineDebugging.kt\"}
    long androidx.tracing.Trace.sTraceTagApp -> a
    5:17:kotlin.coroutines.CoroutineContext kotlin.coroutines.CoroutineContext$Element$DefaultImpls.minusKey(kotlin.coroutines.CoroutineContext$Element,kotlin.coroutines.CoroutineContext$Key):73:73 -> B
      # {\"id\":\"com.android.tools.r8.residualsignature\",\"signature\":\"(LX0/g;LX0/h;)LX0/i;\"}
    5:9:kotlin.coroutines.CoroutineContext kotlin.coroutines.CoroutineContext$Element$DefaultImpls.plus(kotlin.coroutines.CoroutineContext$Element,kotlin.coroutines.CoroutineContext):59 -> C
";
        let mapping = parse_mapping(text).unwrap();
        assert_eq!(mapping.classes.len(), 1);
        assert_eq!(mapping.classes[0].fields[0].obfuscated_name, "a");
        assert_eq!(mapping.classes[0].methods.len(), 2);
        assert_eq!(mapping.classes[0].methods[0].obfuscated_name, "B");
        assert!(
            mapping
                .comments
                .iter()
                .any(|c| c.contains("residualsignature"))
        );
    }
}
