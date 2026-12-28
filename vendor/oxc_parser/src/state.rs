use std::collections::BTreeMap;

use rustc_hash::{FxHashMap, FxHashSet};

use oxc_allocator::{Address, Allocator, ArenaVec};
use oxc_ast::ast::Expression;
use oxc_span::Span;
use oxc_syntax::node::NodeId;

use crate::{js::CoverElement, top_level_await::StatementCheckpoint, ts::TypeArgumentLookahead};

/// The initializer and diagnostic span of a shorthand property awaiting cover validation.
pub struct CoverInitializedName<'a> {
    pub span: Span,
    pub initializer: Expression<'a>,
}

pub struct ParserState<'a> {
    /// Positions of `(` tokens whose `( … ) : Type =>` continuation was rejected as an arrow
    /// function, so that enclosing speculation does not try the same return type twice.
    pub not_parenthesized_arrow: FxHashSet<u32>,

    /// Elements of the `CoverParenthesizedExpressionAndArrowParameterList`s being parsed.
    ///
    /// A stack shared by nested cover lists: each list owns the elements above the length it
    /// recorded when it started, and removes them once the token after `)` decides whether
    /// they are arrow function parameters or a parenthesized expression.
    ///
    /// Kept in the arena, like `cover_parenthesized`, so that parsing a small file does not
    /// pay for heap allocations.
    pub cover_elements: ArenaVec<'a, CoverElement<'a>>,

    /// Whether an identifier named `await` was checked where `await` is not reserved.
    /// Tells whether the arguments of `async(…)` have to be parsed again as parameters.
    pub mentions_await: bool,

    /// Number of cover lists whose elements are currently being parsed.
    pub cover_depth: u32,

    /// Start offsets of the expressions directly inside parentheses that were parsed while an
    /// enclosing cover list was still undecided, in source order.
    ///
    /// `([(a)]) => 0` and `([(a) = 1]) => 0` are Syntax Errors, but the parentheses do not
    /// survive in the AST: `ParenthesizedExpression` is omitted without `preserve_parens`,
    /// and assignment targets never keep it.
    /// Like `cover_elements`, each cover list owns the entries above its recorded length.
    pub cover_parenthesized: ArenaVec<'a, u32>,

    /// The start of the `ParenthesizedExpression` built last, and the start of the expression
    /// innermost in its parentheses. A chain of parentheses, `((a))`, reads its innermost
    /// expression's start from here instead of walking the chain at each level, which is
    /// quadratic in its length. A rewind leaves no stale entry: only a parse of the same offset
    /// can build another `ParenthesizedExpression` that starts there, and it records its own.
    pub last_parenthesized: (u32, u32),

    /// Where each walk for a `/*#__PURE__*/` comment started, as `(address, in_primary)`, and the
    /// target call or `new` node it found. Nested `/*#__PURE__*/(` wraps each level's expression
    /// around one a level inside it walked, so a walk stops at the first start it reaches with the
    /// same `in_primary` state and takes its answer. Each node is then walked at most once. An
    /// address can't name another node: the arena never frees or reuses one, and no node on a
    /// walked path changes after its walk.
    pub pure_walks: FxHashMap<(Address, bool), Option<NodeId>>,

    /// Where each walk for a `/*#__NOINLINE__*/` comment started, as the address of the
    /// parenthesized expression's inner expression, and the start offset of the call it targets.
    /// Nested `/*#__NOINLINE__*/(` stops at the first cached expression, keeping the walk linear.
    pub no_inline_walks: FxHashMap<Address, Option<u32>>,

    /// Zero outside speculative expression type arguments; otherwise their nesting depth.
    pub type_argument_depth: u32,

    /// Allocated only after nested speculation fails or needs delimiter lookahead.
    pub type_argument_lookahead: Option<Box<TypeArgumentLookahead>>,

    /// Temporary storage for `CoverInitializedName` `({ foo = bar })`.
    /// Keyed by `ObjectProperty`'s span.start.
    ///
    /// Ordered, as `trailing_commas` is, so that parsing the arguments of `async(…)` again as
    /// parameters drops the entries inside them without visiting every entry before them.
    /// Neither map forgets an entry no conversion consumes, so visiting them all made each
    /// parse again cost the number of literals before it.
    pub cover_initialized_name: BTreeMap<u32, CoverInitializedName<'a>>,

    /// Trailing comma spans for `ArrayExpression` and `ObjectExpression` ending in a spread.
    /// Used for error reporting when covering a rest assignment target.
    /// Keyed by the expression start and consumed when checked.
    pub trailing_commas: BTreeMap<u32, Span>,

    /// `invalid_assignment` spans of the array, object and assignment expressions directly inside
    /// parentheses that `preserve_parens: false` omits, keyed by the expression start and sorted
    /// by it. Checked when covering a nested assignment target, as in `[([])] = x` and
    /// `[(a = b)] = x`.
    ///
    /// The span is the innermost parentheses around an array or object, or the assignment itself.
    /// The entries inside parentheses are removed when they close, and those of a statement when
    /// it ends: neither can be a nested assignment target anymore.
    pub parenthesized_targets: ArenaVec<'a, (u32, Span)>,

    /// Checkpoints of the top-level statements from the first with an `await` identifier on,
    /// when `sourceType` is `unambiguous` and no module syntax has been found yet.
    ///
    /// See `top_level_await.rs`.
    pub statement_checkpoints: Vec<StatementCheckpoint<'a>>,

    /// Flag to track if an `await` identifier was encountered during statement parsing.
    /// Used to determine if a statement needs to be stored for potential reparsing
    /// in unambiguous mode.
    pub encountered_await_identifier: bool,
}

impl<'a> ParserState<'a> {
    pub fn new(allocator: &'a Allocator) -> Self {
        Self {
            not_parenthesized_arrow: FxHashSet::default(),
            cover_elements: ArenaVec::new_in(&allocator),
            mentions_await: false,
            cover_depth: 0,
            cover_parenthesized: ArenaVec::new_in(&allocator),
            last_parenthesized: (u32::MAX, u32::MAX),
            pure_walks: FxHashMap::default(),
            no_inline_walks: FxHashMap::default(),
            type_argument_depth: 0,
            type_argument_lookahead: None,
            cover_initialized_name: BTreeMap::new(),
            trailing_commas: BTreeMap::new(),
            parenthesized_targets: ArenaVec::new_in(&allocator),
            statement_checkpoints: Vec::new(),
            encountered_await_identifier: false,
        }
    }
}
