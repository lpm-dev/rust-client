/// Split an override selector on path `>` separators without splitting semver
/// range comparators like `>=1.0.0`, `~>1.0.0`, or `>1.0.0` inside `@<range>` tails.
pub fn split_override_selector_segments(key: &str) -> Vec<&str> {
    let bytes = key.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut in_range = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if !in_range && bytes[i] == b'@' {
            if !key[seg_start..i].trim_start().is_empty() {
                in_range = true;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'>' {
            let is_comparator = in_range && is_range_gt_comparator(key, seg_start, i);
            if !is_comparator {
                segments.push(&key[seg_start..i]);
                seg_start = i + 1;
                in_range = false;
                i += 1;
                continue;
            }
        }
        i += 1;
    }
    segments.push(&key[seg_start..]);
    segments
}

/// Split a Yarn `resolutions` selector into path segments.
///
/// Supports `>` path syntax (via [`split_override_selector_segments`]), leading
/// `**/` globs (stripped since LPM path selectors already match at any depth),
/// and Yarn's scope-aware `/` parent/child syntax (e.g.
/// `@testing-library/react-native/jest-matcher-utils` or `ansi-escapes/type-fest`).
pub fn split_yarn_resolution_segments(key: &str) -> Vec<&str> {
    let trimmed = key.trim();
    let stripped = trimmed.strip_prefix("**/").unwrap_or(trimmed);
    let gt_segments = split_override_selector_segments(stripped);
    if gt_segments.len() > 1 {
        return gt_segments;
    }

    let bytes = stripped.as_bytes();
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let mut cursor = i;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b'@') {
            // Skip `@scope/pkg` internal slash so scoped names stay intact.
            if let Some(rel_slash) = stripped[cursor + 1..].find('/') {
                let after_slash = cursor + 1 + rel_slash + 1;
                if let Some(next_slash) = stripped[after_slash..].find('/') {
                    let split_at = after_slash + next_slash;
                    segments.push(&stripped[seg_start..split_at]);
                    seg_start = split_at + 1;
                    i = seg_start;
                    continue;
                }
            }
            break;
        }
        if let Some(rel_slash) = stripped[cursor..].find('/') {
            let split_at = cursor + rel_slash;
            segments.push(&stripped[seg_start..split_at]);
            seg_start = split_at + 1;
            i = seg_start;
            continue;
        }
        break;
    }
    segments.push(&stripped[seg_start..]);
    segments
}

fn is_range_gt_comparator(key: &str, seg_start: usize, gt_pos: usize) -> bool {
    let bytes = key.as_bytes();
    if bytes.get(gt_pos + 1) == Some(&b'=') {
        return true;
    }
    let before = &key[seg_start..gt_pos];
    if before.ends_with('~') {
        return true;
    }
    let before_trimmed = before.trim_end();
    if before_trimmed.ends_with('@')
        || before_trimmed.ends_with("||")
        || before_trimmed.ends_with("npm:")
    {
        return true;
    }
    if before
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_whitespace)
    {
        let after_trimmed = key[gt_pos + 1..].trim_start();
        let token_end = after_trimmed
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '|' | '>' | '@'))
            .unwrap_or(after_trimmed.len());
        let token = &after_trimmed[..token_end];
        if token.is_empty()
            || after_trimmed.as_bytes().get(token_end) == Some(&b'@')
            || token.contains('/')
        {
            return false;
        }
        return is_semver_comparator_operand(token);
    }
    false
}

fn is_semver_comparator_operand(token: &str) -> bool {
    let (stripped_v, rest) = match token.as_bytes().first() {
        Some(b'v' | b'V') => (true, &token[1..]),
        _ => (false, token),
    };
    if stripped_v && !rest.contains('.') {
        return false;
    }
    let without_build = rest.split_once('+').map_or(rest, |(lhs, _)| lhs);
    let (core, prerelease) = without_build
        .split_once('-')
        .map_or((without_build, None), |(lhs, rhs)| (lhs, Some(rhs)));
    let mut parts = core.split('.');
    let mut count = 0usize;
    let mut saw_wildcard = false;
    for part in &mut parts {
        count += 1;
        if count > 3 || part.is_empty() {
            return false;
        }
        if matches!(part, "*" | "x" | "X") && prerelease.is_none() {
            saw_wildcard = true;
        } else if saw_wildcard || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if count == 0 || (count == 1 && saw_wildcard) || (prerelease.is_some() && count != 3) {
        return false;
    }
    if let Some(pre) = prerelease
        && pre
            .split('.')
            .any(|id| id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::split_override_selector_segments;

    #[test]
    fn splits_path_without_breaking_semver_comparators() {
        assert_eq!(
            split_override_selector_segments("baz@>=1.0.0 <2.0.0>bar@>=1"),
            vec!["baz@>=1.0.0 <2.0.0", "bar@>=1"]
        );
        assert_eq!(
            split_override_selector_segments("baz@~>1.0.0>bar@~>2.0.0"),
            vec!["baz@~>1.0.0", "bar@~>2.0.0"]
        );
        assert_eq!(
            split_override_selector_segments("foo@1 > v8"),
            vec!["foo@1 ", " v8"]
        );
        assert_eq!(
            split_override_selector_segments("foo@<2 > v1.0.0>bar"),
            vec!["foo@<2 > v1.0.0", "bar"]
        );
        assert_eq!(
            split_override_selector_segments("foo@1 > 7zip-bin"),
            vec!["foo@1 ", " 7zip-bin"]
        );
        assert_eq!(
            split_override_selector_segments("foo@1 > x"),
            vec!["foo@1 ", " x"]
        );
        assert_eq!(
            split_override_selector_segments("foo@<2 > 1.x>bar"),
            vec!["foo@<2 > 1.x", "bar"]
        );
    }
}
