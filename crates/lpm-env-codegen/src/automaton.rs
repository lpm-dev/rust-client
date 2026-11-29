use crate::GenerateError;
use regex_automata::nfa::thompson::{NFA, State, WhichCaptures};
use serde::ser::SerializeSeq as _;
use serde::{Serialize, Serializer};
use std::sync::OnceLock;

const MAX_STATES: usize = 65_536;
const MAX_EDGES: usize = 262_144;
const MAX_PATTERN_BYTES: usize = 32_768;

pub(crate) enum NfaState {
    ByteRange(u8, u8, usize),
    Transitions(Vec<(u8, u8, usize)>),
    Look { tag: u32, next: usize },
    Union(Vec<usize>),
    BinaryUnion(usize, usize),
    SingleUnion(usize),
    Fail,
    Match,
}

impl Serialize for NfaState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::ByteRange(start, end, next) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element(&0u8)?;
                seq.serialize_element(&[(*start, *end, *next)])?;
                seq.end()
            }
            Self::Transitions(ranges) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element(&0u8)?;
                seq.serialize_element(ranges)?;
                seq.end()
            }
            Self::Look { tag, next } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element(&1u8)?;
                seq.serialize_element(tag)?;
                seq.serialize_element(next)?;
                seq.end()
            }
            Self::Union(alternates) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element(&2u8)?;
                seq.serialize_element(alternates)?;
                seq.end()
            }
            Self::BinaryUnion(alt1, alt2) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element(&2u8)?;
                seq.serialize_element(&[*alt1, *alt2])?;
                seq.end()
            }
            Self::SingleUnion(next) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element(&2u8)?;
                seq.serialize_element(&[*next])?;
                seq.end()
            }
            Self::Fail => {
                let mut seq = serializer.serialize_seq(Some(1))?;
                seq.serialize_element(&3u8)?;
                seq.end()
            }
            Self::Match => {
                let mut seq = serializer.serialize_seq(Some(1))?;
                seq.serialize_element(&4u8)?;
                seq.end()
            }
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Program {
    start: usize,
    states: Vec<NfaState>,
    #[serde(skip)]
    pub(crate) unicode: bool,
}

#[derive(Default)]
pub(crate) struct Compiler {
    states: usize,
    edges: usize,
}

impl Compiler {
    pub fn compile(&mut self, pattern: &str) -> Result<Program, GenerateError> {
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(GenerateError::Budget);
        }
        let nfa = NFA::compiler()
            .configure(
                NFA::config()
                    .which_captures(WhichCaptures::None)
                    .nfa_size_limit(Some(1024 * 1024)),
            )
            .build(pattern)
            .map_err(|_| GenerateError::Pattern)?;
        self.states = self
            .states
            .checked_add(nfa.states().len())
            .ok_or(GenerateError::Budget)?;
        if self.states > MAX_STATES {
            return Err(GenerateError::Budget);
        }
        let mut states = Vec::with_capacity(nfa.states().len());
        let mut program_unicode = false;
        for state in nfa.states() {
            let (value, edges) = match state {
                State::ByteRange { trans } => (
                    NfaState::ByteRange(trans.start, trans.end, trans.next.as_usize()),
                    1,
                ),
                State::Sparse(sparse) => (
                    NfaState::Transitions(
                        sparse
                            .transitions
                            .iter()
                            .map(|t| (t.start, t.end, t.next.as_usize()))
                            .collect(),
                    ),
                    sparse.transitions.len(),
                ),
                State::Dense(dense) => {
                    let mut ranges: Vec<(u8, u8, usize)> = Vec::new();
                    for (byte, next) in dense.transitions.iter().enumerate() {
                        let next = next.as_usize();
                        if next == 0 {
                            continue;
                        }
                        let byte = byte as u8;
                        if let Some(last) = ranges.last_mut()
                            && usize::from(last.1) + 1 == usize::from(byte)
                            && last.2 == next
                        {
                            last.1 = byte;
                        } else {
                            ranges.push((byte, byte, next));
                        }
                    }
                    let edges = ranges.len();
                    (NfaState::Transitions(ranges), edges)
                }
                State::Look { look, next } => {
                    let tag = (*look as u32).trailing_zeros();
                    program_unicode |= matches!(tag, 8 | 9 | 12 | 13 | 16 | 17);
                    (
                        NfaState::Look {
                            tag,
                            next: next.as_usize(),
                        },
                        1,
                    )
                }
                State::Union { alternates } => (
                    NfaState::Union(alternates.iter().map(|id| id.as_usize()).collect()),
                    alternates.len(),
                ),
                State::BinaryUnion { alt1, alt2 } => {
                    (NfaState::BinaryUnion(alt1.as_usize(), alt2.as_usize()), 2)
                }
                State::Capture { next, .. } => (NfaState::SingleUnion(next.as_usize()), 1),
                State::Fail => (NfaState::Fail, 0),
                State::Match { .. } => (NfaState::Match, 0),
            };
            self.edges = self.edges.checked_add(edges).ok_or(GenerateError::Budget)?;
            if self.edges > MAX_EDGES {
                return Err(GenerateError::Budget);
            }
            states.push(value);
        }
        Ok(Program {
            start: nfa.start_unanchored().as_usize(),
            states,
            unicode: program_unicode,
        })
    }
}

pub(crate) fn word_ranges() -> Result<&'static [(u32, u32)], GenerateError> {
    static WORD_RANGES: OnceLock<Option<Vec<(u32, u32)>>> = OnceLock::new();
    WORD_RANGES
        .get_or_init(|| {
            let hir = regex_syntax::Parser::new().parse(r"\w").ok()?;
            match hir.kind() {
                regex_syntax::hir::HirKind::Class(regex_syntax::hir::Class::Unicode(class)) => {
                    Some(
                        class
                            .ranges()
                            .iter()
                            .map(|range| (range.start() as u32, range.end() as u32))
                            .collect(),
                    )
                }
                _ => None,
            }
        })
        .as_deref()
        .ok_or(GenerateError::Pattern)
}
