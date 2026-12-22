//! Splits a script into the commands a shell would run.
//!
//! This reads quotes and operators, not variables or substitutions, so it
//! shows what a script names rather than what it does.

/// One part of a script, in order.
#[derive(Debug, PartialEq, Eq)]
pub enum Part {
    /// The words of a command, without their quotes, the keywords before it
    /// and its redirections.
    Command(Vec<String>),
    /// The start and the end of a subshell, whose working directory is its
    /// own.
    Open,
    Close,
}

/// The words of each command in `script`. See [`Part::Command`].
pub fn commands(script: &str) -> Vec<Vec<String>> {
    parts(script)
        .into_iter()
        .filter_map(|part| match part {
            Part::Command(words) => Some(words),
            Part::Open | Part::Close => None,
        })
        .collect()
}

/// Words that a shell reads as its own where a command would start.
fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "!" | "{"
            | "}"
            | "do"
            | "done"
            | "elif"
            | "else"
            | "esac"
            | "fi"
            | "if"
            | "then"
            | "until"
            | "while"
    )
}

pub fn parts(script: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let mut is_target = false;
    let mut chars = script.chars().peekable();
    let end_command = |words: &mut Vec<String>, parts: &mut Vec<Part>| {
        let keywords = words.iter().take_while(|word| is_keyword(word)).count();
        let command = words.split_off(keywords);
        words.clear();
        if !command.is_empty() {
            parts.push(Part::Command(command));
        }
    };
    let end_word = |word: &mut Option<String>, words: &mut Vec<String>, is_target: &mut bool| {
        if let Some(word) = word.take()
            && !std::mem::take(is_target)
        {
            words.push(word);
        }
    };
    while let Some(char) = chars.next() {
        match char {
            '\'' => {
                let word = word.get_or_insert_default();
                word.extend(chars.by_ref().take_while(|char| *char != '\''));
            }
            '"' | '`' => {
                let word = word.get_or_insert_default();
                while let Some(next) = chars.next() {
                    match next {
                        '\\' if matches!(chars.peek(), Some('"' | '\\' | '`' | '$')) => {
                            word.extend(chars.next());
                        }
                        _ if next == char => break,
                        _ => word.push(next),
                    }
                }
            }
            // Elsewhere a backslash is part of a Windows path.
            '\\' if chars.peek().is_some_and(|next| {
                next.is_whitespace() || "'\"`\\&;|<>()$*?#".contains(*next)
            }) =>
            {
                match chars.next() {
                    Some('\n') | None => {}
                    Some(escaped) => word.get_or_insert_default().push(escaped),
                }
            }
            '<' | '>' => {
                if word
                    .as_ref()
                    .is_some_and(|word| word.bytes().all(|byte| byte.is_ascii_digit()))
                {
                    word = None;
                }
                end_word(&mut word, &mut words, &mut is_target);
                while chars
                    .next_if(|next| matches!(next, '<' | '>' | '&' | '|'))
                    .is_some()
                {}
                is_target = true;
            }
            '&' | '|' | ';' | '\n' | '(' | ')' => {
                end_word(&mut word, &mut words, &mut is_target);
                is_target = false;
                end_command(&mut words, &mut parts);
                match char {
                    '(' => parts.push(Part::Open),
                    ')' => parts.push(Part::Close),
                    _ => {}
                }
            }
            '#' if word.is_none() => while chars.next_if(|next| *next != '\n').is_some() {},
            _ if char.is_whitespace() => end_word(&mut word, &mut words, &mut is_target),
            _ => word.get_or_insert_default().push(char),
        }
    }
    end_word(&mut word, &mut words, &mut is_target);
    end_command(&mut words, &mut parts);
    parts
}

/// [`commands`], and those that one of them is given as text to run, as in
/// `sh -c "a && b"` and `concurrently "a" "b"`.
pub fn all_commands(script: &str) -> Vec<Vec<String>> {
    const MAX_DEPTH: usize = 4;
    fn collect(script: &str, depth: usize, all: &mut Vec<Vec<String>>) {
        for command in commands(script) {
            if depth < MAX_DEPTH {
                for text in command_texts(&command) {
                    collect(text, depth + 1, all);
                }
            }
            all.push(command);
        }
    }
    let mut all = Vec::new();
    collect(script, 0, &mut all);
    all
}

/// Programs [`command_texts`] knows.
const RUNS_TEXT: &[&str] = &[
    "bash",
    "conc",
    "concurrently",
    "cross-env-shell",
    "dash",
    "nodemon",
    "sh",
    "start-server-and-test",
    "start-test",
    "tsc-watch",
    "zsh",
];

/// The arguments of `command` that its program runs as commands.
fn command_texts(command: &[String]) -> Vec<&str> {
    const PASS_ON: &[&str] = &[
        "bunx",
        "cross-env",
        "dotenv",
        "dotenvx",
        "env",
        "env-cmd",
        "exec",
        "lpx",
        "npx",
        "pnpm",
        "yarn",
    ];
    fn program_of(word: &str) -> &str {
        word.rsplit(['/', '\\']).next().unwrap_or(word)
    }
    let mut words = (0..command.len())
        .filter(|at| !is_assignment(&command[*at]) && !command[*at].starts_with('-'));
    let first = words.next();
    let at = match first {
        // The words of a wrapper's options can come before the program.
        Some(first) if PASS_ON.contains(&program_of(&command[first])) => {
            words.find(|at| RUNS_TEXT.contains(&program_of(&command[*at])))
        }
        first => first,
    };
    let Some(at) = at else {
        return Vec::new();
    };
    let program = program_of(&command[at]);
    let arguments = &command[at + 1..];
    let after = |is_option: fn(&str) -> bool| {
        arguments
            .windows(2)
            .find(|pair| is_option(&pair[0]))
            .map(|pair| pair[1].as_str())
            .into_iter()
            .collect()
    };
    match program {
        "sh" | "bash" | "dash" | "zsh" => {
            after(|word| word.starts_with('-') && !word.starts_with("--") && word.ends_with('c'))
        }
        "nodemon" | "tsc-watch" => {
            after(|word| matches!(word, "-x" | "--exec" | "--onSuccess" | "--onFirstSuccess"))
        }
        "conc" | "concurrently" | "cross-env-shell" | "start-server-and-test" | "start-test" => {
            arguments
                .iter()
                .map(String::as_str)
                .filter(|word| !word.starts_with('-'))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Whether a word sets a variable for the command it stands before.
pub fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
        }) && !name.is_empty()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_end_at_operators_outside_quotes() {
        for (script, expected) in [
            ("a b && c | d; e\nf", vec!["a b", "c", "d", "e", "f"]),
            ("echo 'a && b; c'", vec!["echo a && b; c"]),
            (r#"echo "a \"b\" & c""#, vec![r#"echo a "b" & c"#]),
            (r"cp a\ b c", vec!["cp a b c"]),
            (r"node_modules\.bin\x y", vec![r"node_modules\.bin\x y"]),
            ("a > out 2>&1 b", vec!["a b"]),
            ("(a) && $(b c)", vec!["a", "$", "b c"]),
            ("a --x='y z' ''", vec!["a --x=y z "]),
            ("a 'unclosed && b", vec!["a unclosed && b"]),
            ("a b#c # && d\ne '#' f", vec!["a b#c", "e # f"]),
            (
                "if ! a; then b; else { c; } fi; while d; do e if; done",
                vec!["a", "b", "c", "d", "e if"],
            ),
            ("", vec![]),
        ] {
            let joined: Vec<String> = commands(script)
                .iter()
                .map(|words| words.join(" "))
                .collect();
            assert_eq!(joined, expected, "{script}");
        }
    }

    #[test]
    fn a_subshell_opens_and_closes_around_its_commands() {
        let command = |word: &str| Part::Command(vec![word.to_string()]);
        assert_eq!(
            parts("(a; b) && c"),
            [
                Part::Open,
                command("a"),
                command("b"),
                Part::Close,
                command("c")
            ]
        );
    }

    #[test]
    fn commands_given_as_text_are_among_all_commands() {
        for (script, expected) in [
            (
                "sh -c 'a x && b' && c",
                vec!["a x", "b", "sh -c a x && b", "c"],
            ),
            (
                "npx concurrently -k \"a 1\" b",
                vec!["a 1", "b", "npx concurrently -k a 1 b"],
            ),
            (
                "cross-env A=1 bash -lc \"sh -c 'a b'\"",
                vec!["a b", "sh -c a b", "cross-env A=1 bash -lc sh -c 'a b'"],
            ),
            (
                "nodemon -w src --exec 'ts-node x'",
                vec!["ts-node x", "nodemon -w src --exec ts-node x"],
            ),
            ("echo 'a b'", vec!["echo a b"]),
            (
                "dotenv -e .env -- sh -c 'a && b'",
                vec!["a", "b", "dotenv -e .env -- sh -c a && b"],
            ),
            (
                "env -u FOO bash -c \"a b\"",
                vec!["a b", "env -u FOO bash -c a b"],
            ),
            ("sh build.sh -c x", vec!["x", "sh build.sh -c x"]),
        ] {
            let joined: Vec<String> = all_commands(script)
                .iter()
                .map(|words| words.join(" "))
                .collect();
            assert_eq!(joined, expected, "{script}");
        }
    }

    #[test]
    fn an_assignment_starts_with_a_variable_name() {
        for word in ["A=1", "_a2=", "PATH=x=y"] {
            assert!(is_assignment(word), "{word}");
        }
        for word in ["--a=1", "2A=1", "=x", "a", "a.b=1"] {
            assert!(!is_assignment(word), "{word}");
        }
    }
}
