//! Environment variable expansion for hook scripts
//!
//! Provides simple `${VAR}` expansion using an `IndexMap` of variables.

use indexmap::IndexMap;
use std::borrow::Cow;

/// Expand environment variables in a string (simple `${VAR}` expansion)
///
/// Uses `Cow` to avoid allocation when no substitution is needed.
pub(crate) fn expand_env_vars<'a>(
    input: &'a str,
    env_vars: &IndexMap<String, String>,
) -> Cow<'a, str> {
    if !input.contains("${") {
        return Cow::Borrowed(input);
    }

    // The scan is over bytes, not characters. `${` and `}` are ASCII, and
    // byte offsets are the only thing that can index a `&str`: a character
    // offset would land in the middle of a multi-byte character and panic.
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut last_end = 0;
    let mut i = 0;

    while i + 1 < bytes.len() {
        let starts_placeholder = bytes.get(i) == Some(&b'$') && bytes.get(i + 1) == Some(&b'{');
        if !starts_placeholder {
            i += 1;
            continue;
        }

        // Without a closing brace this is not a variable reference, and the
        // text is left as it is.
        let Some(offset) = bytes
            .get(i + 2..)
            .and_then(|rest| rest.iter().position(|&byte| byte == b'}'))
        else {
            i += 1;
            continue;
        };

        let var_start = i + 2;
        let var_end = var_start + offset;

        result.push_str(&input[last_end..i]);

        let var_name = &input[var_start..var_end];
        if let Some(value) = env_vars.get(var_name) {
            result.push_str(value);
        } else {
            result.push_str(&input[i..=var_end]);
        }

        last_end = var_end + 1;
        i = var_end + 1;
    }

    if last_end == 0 {
        Cow::Borrowed(input)
    } else {
        result.push_str(&input[last_end..]);
        Cow::Owned(result)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use indexmap::IndexMap;

    fn env_with(vars: &[(&str, &str)]) -> IndexMap<String, String> {
        let mut map = IndexMap::new();
        for (k, v) in vars {
            map.insert((*k).to_owned(), (*v).to_owned());
        }
        map
    }

    #[test]
    fn test_expand_env_vars_no_variables() {
        let env = IndexMap::new();
        let input = "plain text without variables";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, input);
        assert!(matches!(result, Cow::Borrowed(_)));
    }

    #[test]
    fn test_expand_env_vars_single_variable() {
        let env = env_with(&[("NAME", "Alice")]);
        let input = "Hello, ${NAME}!";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "Hello, Alice!");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn test_expand_env_vars_multiple_variables() {
        let env = env_with(&[("FIRST", "John"), ("LAST", "Doe")]);
        let input = "${FIRST} ${LAST}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "John Doe");
    }

    #[test]
    fn test_expand_env_vars_undefined_variable() {
        let env = IndexMap::new();
        let input = "Value: ${UNDEFINED}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "Value: ${UNDEFINED}");
    }

    #[test]
    fn test_expand_env_vars_unclosed_brace() {
        let env = env_with(&[("VAR", "value")]);
        let input = "Unclosed: ${VAR";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "Unclosed: ${VAR");
    }

    #[test]
    fn test_expand_env_vars_empty_variable_name() {
        let env = IndexMap::new();
        let input = "Empty: ${}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "Empty: ${}");
    }

    #[test]
    fn test_expand_env_vars_nested_braces() {
        let env = env_with(&[("OUTER", "outer")]);
        let input = "${OUTER} and ${INNER}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "outer and ${INNER}");
    }

    #[test]
    fn test_expand_env_vars_at_start() {
        let env = env_with(&[("VAR", "start")]);
        let input = "${VAR} text";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "start text");
    }

    #[test]
    fn test_expand_env_vars_at_end() {
        let env = env_with(&[("VAR", "end")]);
        let input = "text ${VAR}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "text end");
    }

    #[test]
    fn test_expand_env_vars_only_variable() {
        let env = env_with(&[("VAR", "value")]);
        let input = "${VAR}";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "value");
    }

    #[test]
    fn test_expand_env_vars_handles_non_ascii_text() {
        // The scan used to walk the string by character and then index the
        // string by that character offset, which is not a byte offset: on
        // non-ASCII input it landed inside a character and panicked.
        let env = env_with(&[("VAR", "value")]);
        // The multi-byte character sits right before the placeholder: that
        // is where the character offset and the byte offset disagree.
        let input = "\u{e9}${VAR} na\u{ef}ve";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "\u{e9}value na\u{ef}ve");
    }

    #[test]
    fn test_expand_env_vars_does_not_duplicate_text_before_an_unclosed_brace() {
        // An unterminated `${` used to push the text before it a second
        // time when the string also held a valid placeholder.
        let env = env_with(&[("A", "1")]);
        let input = "x${A}y${B";
        let result = expand_env_vars(input, &env);

        assert_eq!(result, "x1y${B");
    }
}
