use super::{CallSpan, SwiftRequirement, parse_string_literal, skip_space_and_comments};
use lpm_common::LpmError;
use std::ops::Range;

fn argument_tokens(content: &str, call: CallSpan) -> Option<Vec<Range<usize>>> {
    let bytes = content.as_bytes();
    let mut tokens = Vec::with_capacity(7);
    let mut index = call.open + 1;
    while index < call.close {
        index = skip_space_and_comments(content, index, call.close);
        if index >= call.close {
            break;
        }
        let start = index;
        index = match bytes[index] {
            b'"' => parse_string_literal(content, index, call.close)?.1,
            b':' | b',' => index + 1,
            b'.' if bytes[index..].starts_with(b"..<") => index + 3,
            byte if byte.is_ascii_alphabetic() => super::identifier_end(bytes, index, call.close),
            _ => return None,
        };
        tokens.push(start..index);
        if tokens.len() == 7 {
            index = skip_space_and_comments(content, index, call.close);
            return (index == call.close || bytes.get(index) == Some(&b',')).then_some(tokens);
        }
    }
    Some(tokens)
}

fn has_comment(slice: &str) -> bool {
    slice.contains("/*") || slice.contains("//")
}

pub(super) fn requirement_replacements(
    content: &str,
    call: CallSpan,
    desired: &SwiftRequirement,
) -> Result<Vec<(Range<usize>, String)>, LpmError> {
    let unsupported = || {
        LpmError::Swift(
        "Cannot safely update this Package.swift registry requirement. Use a literal `from:`, `exact:`, or version range before installation.".into(),
    )
    };
    let tokens = argument_tokens(content, call).ok_or_else(unsupported)?;
    let text = |index: usize| &content[tokens[index].clone()];
    if tokens.len() != 7
        || text(0) != "id"
        || text(1) != ":"
        || text(3) != ","
        || !text(2).starts_with('"')
    {
        return Err(unsupported());
    }
    let literal = |index: usize| {
        parse_string_literal(content, tokens[index].start, tokens[index].end)
            .map(|(value, _)| value)
    };
    let current = match (text(4), text(5), text(6)) {
        ("from", ":", _) => SwiftRequirement::UpToNextMajor(literal(6).ok_or_else(unsupported)?),
        ("exact", ":", _) => SwiftRequirement::Exact(literal(6).ok_or_else(unsupported)?),
        (_, "..<", _) => SwiftRequirement::Range {
            lower: literal(4).ok_or_else(unsupported)?,
            upper: literal(6).ok_or_else(unsupported)?,
        },
        _ => return Err(unsupported()),
    };
    if current == *desired {
        return Ok(Vec::new());
    }

    let gap_first = &content[tokens[4].end..tokens[5].start];
    let gap_second = &content[tokens[5].end..tokens[6].start];
    if !has_comment(gap_first) && !has_comment(gap_second) {
        let replacement = desired.render_requirement_expr();
        return Ok(vec![(tokens[4].start..tokens[6].end, replacement)]);
    }

    let (first_rep, op_rep, third_rep) = match desired {
        SwiftRequirement::UpToNextMajor(version) => {
            ("from".into(), ":".into(), format!("\"{version}\""))
        }
        SwiftRequirement::Exact(version) => ("exact".into(), ":".into(), format!("\"{version}\"")),
        SwiftRequirement::Range { lower, upper } => {
            // Swift treats `..<` as prefix/postfix if only one side has whitespace
            // or a comment, so pad any empty gap on either side of `..<`.
            let op = match (gap_first.is_empty(), gap_second.is_empty()) {
                (true, true) => "..<".into(),
                (true, false) => " ..<".into(),
                (false, true) => "..< ".into(),
                (false, false) => "..<".into(),
            };
            (format!("\"{lower}\""), op, format!("\"{upper}\""))
        }
    };
    let mut edits = Vec::with_capacity(3);
    if text(4) != first_rep {
        edits.push((tokens[4].clone(), first_rep));
    }
    if op_rep == ":" && !has_comment(gap_first) && !gap_first.is_empty() {
        edits.push((tokens[4].end..tokens[5].end, op_rep));
    } else if text(5) != op_rep {
        edits.push((tokens[5].clone(), op_rep));
    }
    if text(6) != third_rep {
        edits.push((tokens[6].clone(), third_rep));
    }
    Ok(edits)
}

#[cfg(test)]
pub(super) fn update_requirement(
    content: &str,
    call: CallSpan,
    desired: &SwiftRequirement,
) -> Result<String, LpmError> {
    let edits = requirement_replacements(content, call, desired)?;
    if edits.is_empty() {
        return Ok(content.to_owned());
    }
    let mut updated = content.to_owned();
    for (range, replacement) in edits.into_iter().rev() {
        updated.replace_range(range, &replacement);
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_requirement_updates_preserve_trailing_package_traits() {
        let original = r#".package(id: "lpmdev.acme_kit", from: "1.0.0", /* traits */ traits: [.trait(name: "UI", condition: .when(traits: ["Views"]))])"#;
        let call = CallSpan {
            start: 0,
            open: original.find('(').unwrap(),
            close: original.len() - 1,
        };
        assert_eq!(
            update_requirement(
                original,
                call,
                &SwiftRequirement::UpToNextMajor("1.0.0".into())
            )
            .unwrap(),
            original
        );
        assert_eq!(
            update_requirement(
                original,
                call,
                &SwiftRequirement::UpToNextMajor("2.0.0".into())
            )
            .unwrap(),
            original.replace("1.0.0", "2.0.0")
        );
    }

    #[test]
    fn requirement_mode_changes_preserve_comments_and_produce_stable_edits() {
        let original = r#".package(id: "lpmdev.acme_kit", from/* note */: /* lower */"1.0.0",)"#;
        let call = CallSpan {
            start: 0,
            open: original.find('(').unwrap(),
            close: original.len() - 1,
        };
        let range = SwiftRequirement::Range {
            lower: "2.0.0".into(),
            upper: "2.1.0".into(),
        };
        let updated = update_requirement(original, call, &range).unwrap();
        assert_eq!(
            updated,
            r#".package(id: "lpmdev.acme_kit", "2.0.0"/* note */..< /* lower */"2.1.0",)"#
        );
        let call = CallSpan {
            close: updated.len() - 1,
            ..call
        };
        assert_eq!(update_requirement(&updated, call, &range).unwrap(), updated);
        let exact =
            update_requirement(&updated, call, &SwiftRequirement::Exact("3.0.0".into())).unwrap();
        assert_eq!(
            exact,
            r#".package(id: "lpmdev.acme_kit", exact/* note */: /* lower */"3.0.0",)"#
        );
    }

    #[test]
    fn repeated_requirement_form_changes_do_not_accumulate_whitespace() {
        let mut current = r#".package(id: "lpmdev.acme_kit", exact: "1.0.0")"#.to_owned();
        let steps = [
            SwiftRequirement::UpToNextMajor("1.0.0".into()),
            SwiftRequirement::Range {
                lower: "1.1.0".into(),
                upper: "1.2.0".into(),
            },
            SwiftRequirement::UpToNextMajor("2.0.0".into()),
            SwiftRequirement::Exact("1.0.0".into()),
            SwiftRequirement::Range {
                lower: "1.0.0".into(),
                upper: "2.0.0".into(),
            },
            SwiftRequirement::UpToNextMajor("2.0.0".into()),
        ];
        for step in steps {
            let call = CallSpan {
                start: 0,
                open: current.find('(').unwrap(),
                close: current.len() - 1,
            };
            current = update_requirement(&current, call, &step).unwrap();
        }
        assert_eq!(current, r#".package(id: "lpmdev.acme_kit", from: "2.0.0")"#);
    }

    #[test]
    fn range_conversion_with_comment_after_colon_keeps_balanced_operator_spacing() {
        let original = r#".package(id: "lpmdev.acme_kit", from: /* keep */ "1.0.0")"#;
        let call = CallSpan {
            start: 0,
            open: original.find('(').unwrap(),
            close: original.len() - 1,
        };
        let range = SwiftRequirement::Range {
            lower: "1.0.0".into(),
            upper: "2.0.0".into(),
        };
        let updated = update_requirement(original, call, &range).unwrap();
        assert_eq!(
            updated,
            r#".package(id: "lpmdev.acme_kit", "1.0.0" ..< /* keep */ "2.0.0")"#
        );

        let updated_call = CallSpan {
            close: updated.len() - 1,
            ..call
        };
        let bumped = update_requirement(
            &updated,
            updated_call,
            &SwiftRequirement::Range {
                lower: "1.0.0".into(),
                upper: "3.0.0".into(),
            },
        )
        .unwrap();
        assert_eq!(
            bumped,
            r#".package(id: "lpmdev.acme_kit", "1.0.0" ..< /* keep */ "3.0.0")"#
        );

        let bumped_call = CallSpan {
            close: bumped.len() - 1,
            ..call
        };
        let back_to_exact = update_requirement(
            &bumped,
            bumped_call,
            &SwiftRequirement::Exact("3.0.0".into()),
        )
        .unwrap();
        assert_eq!(
            back_to_exact,
            r#".package(id: "lpmdev.acme_kit", exact: /* keep */ "3.0.0")"#
        );
    }

    #[test]
    fn range_conversion_with_comment_before_colon_pads_trailing_operator_space() {
        let original = r#".package(id: "lpmdev.acme_kit", from/* keep */:"1.0.0")"#;
        let call = CallSpan {
            start: 0,
            open: original.find('(').unwrap(),
            close: original.len() - 1,
        };
        let updated = update_requirement(
            original,
            call,
            &SwiftRequirement::Range {
                lower: "1.0.0".into(),
                upper: "2.0.0".into(),
            },
        )
        .unwrap();
        assert_eq!(
            updated,
            r#".package(id: "lpmdev.acme_kit", "1.0.0"/* keep */..< "2.0.0")"#
        );
    }
}
