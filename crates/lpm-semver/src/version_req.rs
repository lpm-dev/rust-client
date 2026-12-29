use crate::version::{Version, parse_ascii_u64, parse_canonical};
use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;

/// Single fast-path comparator evaluated directly on compact [`Version`] values
/// without constructing `node_semver::Range` or `node_semver::Version`.
#[derive(Debug, Clone)]
enum SimpleComparator {
    /// Matches any non-prerelease version (`*`, `x`, `X`).
    Any,
    /// Exact version match (`1.2.3`, `=1.2.3`, `1.2.3-rc.1`).
    Exact(Version),
    /// Bounded interval over `[lower, upper)` / `(lower, upper]` / `[lower, upper]` / `(lower, upper)`
    /// where `upper` is a stable `(major, minor, patch)` tuple (used for `^`, `~`, partials, and
    /// 2-comparator conjunctions such as `>=a <b`, `>=a <=b`, `>a <b`, `>a <=b`).
    HalfOpen {
        lower: Version,
        upper: (u64, u64, u64),
        lower_inclusive: bool,
        upper_inclusive: bool,
    },
    /// `>= lower`
    Gte(Version),
    /// `> lower`
    Gt(Version),
    /// `<= upper`
    Lte(Version),
    /// `< upper`
    Lt(Version),
    /// `< (major, minor, patch)-0` (used for `<1.2`, `<=1.2`, `<1`, etc.).
    BeforeTuple(u64, u64, u64),
}

impl SimpleComparator {
    #[inline]
    fn matches(&self, version: &Version) -> bool {
        match self {
            Self::Any => !version.is_prerelease(),
            Self::Exact(target) => version == target,
            Self::HalfOpen {
                lower,
                upper,
                lower_inclusive,
                upper_inclusive,
            } => {
                if version.is_prerelease() {
                    if !lower.is_prerelease() || !version.same_core(lower) {
                        return false;
                    }
                    if *lower_inclusive {
                        version >= lower
                    } else {
                        version > lower
                    }
                } else {
                    let lower_ok = if *lower_inclusive {
                        version >= lower
                    } else {
                        version > lower
                    };
                    let tuple = (version.major(), version.minor(), version.patch());
                    let upper_ok = if *upper_inclusive {
                        tuple <= *upper
                    } else {
                        tuple < *upper
                    };
                    lower_ok && upper_ok
                }
            }
            Self::Gte(lower) => {
                if version.is_prerelease() {
                    lower.is_prerelease() && version.same_core(lower) && version >= lower
                } else {
                    version >= lower
                }
            }
            Self::Gt(lower) => {
                if version.is_prerelease() {
                    lower.is_prerelease() && version.same_core(lower) && version > lower
                } else {
                    version > lower
                }
            }
            Self::Lte(upper) => {
                if version.is_prerelease() {
                    upper.is_prerelease() && version.same_core(upper) && version <= upper
                } else {
                    version <= upper
                }
            }
            Self::Lt(upper) => {
                if version.is_prerelease() {
                    upper.is_prerelease() && version.same_core(upper) && version < upper
                } else {
                    version < upper
                }
            }
            Self::BeforeTuple(major, minor, patch) => {
                !version.is_prerelease()
                    && (version.major(), version.minor(), version.patch())
                        < (*major, *minor, *patch)
            }
        }
    }

    fn min_version(&self) -> Option<Version> {
        match self {
            Self::Any => Some(Version::new(0, 0, 0)),
            Self::Exact(v) | Self::Gte(v) => Some(v.clone()),
            Self::HalfOpen {
                lower,
                lower_inclusive: true,
                ..
            } => Some(lower.clone()),
            Self::HalfOpen {
                lower,
                lower_inclusive: false,
                ..
            } => {
                let candidate = gt_successor(lower)?;
                self.matches(&candidate).then_some(candidate)
            }
            Self::Gt(v) => gt_successor(v),
            Self::Lte(v) => {
                let zero = Version::new(0, 0, 0);
                if self.matches(&zero) {
                    Some(zero)
                } else if v.is_prerelease() {
                    let min_pre =
                        Version::from_normalized_parts(v.major(), v.minor(), v.patch(), "0", "");
                    self.matches(&min_pre).then_some(min_pre)
                } else {
                    None
                }
            }
            Self::Lt(v) => {
                let zero = Version::new(0, 0, 0);
                if self.matches(&zero) {
                    Some(zero)
                } else if v.is_prerelease() {
                    let min_pre =
                        Version::from_normalized_parts(v.major(), v.minor(), v.patch(), "0", "");
                    self.matches(&min_pre).then_some(min_pre)
                } else {
                    None
                }
            }
            Self::BeforeTuple(major, minor, patch) => {
                ((*major, *minor, *patch) > (0, 0, 0)).then(|| Version::new(0, 0, 0))
            }
        }
    }

    #[inline]
    fn narrow_descending_bounds<T>(
        &self,
        descending: &[T],
        to_version: &impl Fn(&T) -> &Version,
    ) -> (usize, usize) {
        let len = descending.len();
        match self {
            Self::Any => (0, len),
            Self::Exact(target) => {
                let start = descending.partition_point(|item| to_version(item) > target);
                let end =
                    start + descending[start..].partition_point(|item| to_version(item) >= target);
                (start, end)
            }
            Self::HalfOpen {
                lower,
                upper,
                lower_inclusive,
                upper_inclusive,
            } => {
                let start = descending.partition_point(|item| {
                    let v = to_version(item);
                    let tuple = (v.major(), v.minor(), v.patch());
                    if *upper_inclusive {
                        tuple > *upper
                    } else {
                        tuple >= *upper
                    }
                });
                let end = start
                    + descending[start..].partition_point(|item| {
                        let v = to_version(item);
                        if *lower_inclusive {
                            v >= lower
                        } else {
                            v > lower
                        }
                    });
                (start, end)
            }
            Self::Gte(lower) => {
                let end = descending.partition_point(|item| to_version(item) >= lower);
                (0, end)
            }
            Self::Gt(lower) => {
                let end = descending.partition_point(|item| to_version(item) > lower);
                (0, end)
            }
            Self::Lte(upper) => {
                let start = descending.partition_point(|item| to_version(item) > upper);
                (start, len)
            }
            Self::Lt(upper) => {
                let start = descending.partition_point(|item| to_version(item) >= upper);
                (start, len)
            }
            Self::BeforeTuple(major, minor, patch) => {
                let bound = (*major, *minor, *patch);
                let start = descending.partition_point(|item| {
                    let v = to_version(item);
                    (v.major(), v.minor(), v.patch()) >= bound
                });
                (start, len)
            }
        }
    }
}

fn gt_successor(v: &Version) -> Option<Version> {
    if v.is_prerelease() {
        let mut pre = String::with_capacity(v.pre_str().len() + 2);
        pre.push_str(v.pre_str());
        pre.push_str(".0");
        Some(Version::from_normalized_parts(
            v.major(),
            v.minor(),
            v.patch(),
            &pre,
            "",
        ))
    } else {
        let patch = v.patch().checked_add(1)?;
        Some(Version::new(v.major(), v.minor(), patch))
    }
}

/// Compact npm semver range that evaluates common ranges (`*`, exact, `^`, `~`,
/// `<`/`<=`/`>`/`>=`, `>=a <b`, and `||` disjunctions of those) directly on
/// [`Version`] with zero `node_semver::Range` allocations, falling back to
/// `node_semver::Range` only for exotic range syntax.
#[derive(Debug, Clone)]
pub struct CompactRange {
    matcher: RangeMatcher,
}

#[derive(Debug, Clone)]
enum RangeMatcher {
    Single(SimpleComparator),
    Disjunction(Box<[SimpleComparator]>),
    Fallback(Box<node_semver::Range>),
}

impl CompactRange {
    /// Wildcard range (`*`), matching any non-prerelease version.
    #[inline]
    pub fn any() -> Self {
        Self {
            matcher: RangeMatcher::Single(SimpleComparator::Any),
        }
    }

    /// Exact version match (`=version`).
    #[inline]
    pub fn exact(version: Version) -> Self {
        Self {
            matcher: RangeMatcher::Single(SimpleComparator::Exact(version)),
        }
    }

    /// Parse an npm semver range using the fast path when possible and
    /// falling back to LPM's defensive `node-semver` wrapper otherwise.
    pub fn parse(input: &str) -> Result<Self, LpmError> {
        let trimmed = input.trim();
        if let Some(matcher) = try_parse_fast_range(trimmed) {
            return Ok(Self { matcher });
        }
        let parsed = parse_node_semver_range(input)?;
        Ok(Self {
            matcher: RangeMatcher::Fallback(Box::new(parsed)),
        })
    }

    /// Whether this range fell back to `node_semver::Range` instead of the
    /// zero-allocation fast path.
    #[inline]
    pub fn is_fallback(&self) -> bool {
        matches!(self.matcher, RangeMatcher::Fallback(_))
    }

    /// Whether this range is a pure wildcard (`*`, `x`, `X`, or empty string).
    #[inline]
    pub fn is_any(&self) -> bool {
        matches!(self.matcher, RangeMatcher::Single(SimpleComparator::Any))
    }

    /// Check if `version` satisfies this range.
    #[inline]
    pub fn matches(&self, version: &Version) -> bool {
        match &self.matcher {
            RangeMatcher::Single(comp) => comp.matches(version),
            RangeMatcher::Disjunction(comps) => comps.iter().any(|comp| comp.matches(version)),
            RangeMatcher::Fallback(range) => range.satisfies(&version.to_node_semver()),
        }
    }

    /// If this range is a single exact version comparator (`1.2.3`, `=1.2.3`),
    /// return a reference to the target version without cloning.
    #[inline]
    pub fn exact_version(&self) -> Option<&Version> {
        match &self.matcher {
            RangeMatcher::Single(SimpleComparator::Exact(version)) => Some(version),
            _ => None,
        }
    }

    /// Narrow a descending-sorted slice to a sound subslice containing every
    /// element that can satisfy this range.
    #[inline]
    pub fn narrow_descending_by<'a, T>(
        &self,
        descending: &'a [T],
        to_version: impl Fn(&T) -> &Version,
    ) -> &'a [T] {
        if descending.is_empty() {
            return descending;
        }
        match &self.matcher {
            RangeMatcher::Single(comp) => {
                let (start, end) = comp.narrow_descending_bounds(descending, &to_version);
                &descending[start..end]
            }
            RangeMatcher::Disjunction(comps) => {
                let mut min_start = descending.len();
                let mut max_end = 0usize;
                for comp in comps.iter() {
                    let (start, end) = comp.narrow_descending_bounds(descending, &to_version);
                    if start < end {
                        min_start = min_start.min(start);
                        max_end = max_end.max(end);
                    }
                }
                if min_start < max_end {
                    &descending[min_start..max_end]
                } else {
                    &[]
                }
            }
            RangeMatcher::Fallback(_) => descending,
        }
    }

    /// Returns a sound minimum version satisfying this range (exact minimum across
    /// fast-path comparators, or `node_semver::Range::min_version` on fallback).
    pub fn min_version(&self) -> Option<Version> {
        match &self.matcher {
            RangeMatcher::Single(comp) => comp.min_version(),
            RangeMatcher::Disjunction(comps) => {
                comps.iter().filter_map(SimpleComparator::min_version).min()
            }
            RangeMatcher::Fallback(range) => {
                let min = range.min_version().map(Version::from_node_semver)?;
                if min.major() == 0 && min.minor() == 0 && min.patch() == 0 && !min.is_prerelease()
                {
                    let min_pre = Version::from_normalized_parts(0, 0, 0, "0", "");
                    if range.satisfies(&min_pre.to_node_semver()) {
                        return Some(min_pre);
                    }
                }
                Some(min)
            }
        }
    }

    /// Returns `true` when every version satisfying `self` is guaranteed to
    /// satisfy `other`. Fails closed (`false`) when either range uses the
    /// `node-semver` fallback path or containment cannot be proven.
    pub fn is_subset_of(&self, other: &Self) -> bool {
        let (Some(self_comps), Some(other_comps)) =
            (self.fast_comparators(), other.fast_comparators())
        else {
            return false;
        };
        let self_stable = merged_stable_intervals(self_comps);
        let other_stable = merged_stable_intervals(other_comps);
        if !self_stable.iter().all(|s| {
            other_stable
                .iter()
                .any(|o| o.start <= s.start && s.end <= o.end)
        }) {
            return false;
        }
        self_comps.iter().all(|comp| {
            let pre = comp.prerelease_set();
            pre.is_subset_of(other_comps)
        })
    }

    /// Returns `true` when no version can satisfy both `self` and `other`.
    /// Fails closed (`false`, assuming potential overlap) when either range
    /// uses the `node-semver` fallback path or disjointness cannot be proven.
    pub fn is_disjoint_from(&self, other: &Self) -> bool {
        let (Some(self_comps), Some(other_comps)) =
            (self.fast_comparators(), other.fast_comparators())
        else {
            return false;
        };
        let self_stable = merged_stable_intervals(self_comps);
        let other_stable = merged_stable_intervals(other_comps);
        for s in &self_stable {
            for o in &other_stable {
                if s.start <= o.end && o.start <= s.end {
                    return false;
                }
            }
        }
        for s_comp in self_comps {
            let s_pre = s_comp.prerelease_set();
            for o_comp in other_comps {
                if !s_pre.is_disjoint_from(&o_comp.prerelease_set()) {
                    return false;
                }
            }
        }
        true
    }

    fn fast_comparators(&self) -> Option<&[SimpleComparator]> {
        match &self.matcher {
            RangeMatcher::Single(comp) => Some(std::slice::from_ref(comp)),
            RangeMatcher::Disjunction(comps) => Some(comps),
            RangeMatcher::Fallback(_) => None,
        }
    }
}

type CoreTuple = (u64, u64, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StableInterval {
    start: CoreTuple,
    end: CoreTuple,
}

fn next_core_tuple((major, minor, patch): CoreTuple) -> Option<CoreTuple> {
    if let Some(p) = patch.checked_add(1) {
        Some((major, minor, p))
    } else if let Some(m) = minor.checked_add(1) {
        Some((major, m, 0))
    } else {
        major.checked_add(1).map(|maj| (maj, 0, 0))
    }
}

fn prev_core_tuple((major, minor, patch): CoreTuple) -> Option<CoreTuple> {
    if let Some(p) = patch.checked_sub(1) {
        Some((major, minor, p))
    } else if let Some(m) = minor.checked_sub(1) {
        Some((major, m, u64::MAX))
    } else {
        major.checked_sub(1).map(|maj| (maj, u64::MAX, u64::MAX))
    }
}

fn merged_stable_intervals(comps: &[SimpleComparator]) -> Vec<StableInterval> {
    let mut intervals: Vec<StableInterval> = comps
        .iter()
        .filter_map(SimpleComparator::stable_interval)
        .collect();
    if intervals.len() <= 1 {
        return intervals;
    }
    intervals.sort_by_key(|interval| (interval.start, interval.end));
    let mut merged: Vec<StableInterval> = Vec::with_capacity(intervals.len());
    for interval in intervals {
        if let Some(last) = merged.last_mut()
            && (interval.start <= last.end
                || next_core_tuple(last.end).is_some_and(|next| interval.start <= next))
        {
            if interval.end > last.end {
                last.end = interval.end;
            }
        } else {
            merged.push(interval);
        }
    }
    merged
}

enum PreSet<'a> {
    None,
    Exact(&'a Version),
    AtLeast { bound: &'a Version, inclusive: bool },
    AtMost { bound: &'a Version, inclusive: bool },
}

impl PreSet<'_> {
    fn core(&self) -> Option<CoreTuple> {
        let v = match self {
            Self::None => return None,
            Self::Exact(v) => v,
            Self::AtLeast { bound, .. } | Self::AtMost { bound, .. } => bound,
        };
        Some((v.major(), v.minor(), v.patch()))
    }

    fn is_subset_of(&self, other_comps: &[SimpleComparator]) -> bool {
        match self {
            Self::None => true,
            Self::Exact(v) => other_comps.iter().any(|comp| comp.matches(v)),
            Self::AtLeast { bound, inclusive } => other_comps.iter().any(|comp| {
                matches!(
                    comp.prerelease_set(),
                    PreSet::AtLeast {
                        bound: o_bound,
                        inclusive: o_inc,
                    } if o_bound.same_core(bound)
                        && (o_bound < *bound || (o_bound == *bound && (o_inc || !*inclusive)))
                )
            }),
            Self::AtMost { bound, inclusive } => other_comps.iter().any(|comp| {
                matches!(
                    comp.prerelease_set(),
                    PreSet::AtMost {
                        bound: o_bound,
                        inclusive: o_inc,
                    } if o_bound.same_core(bound)
                        && (o_bound > *bound || (o_bound == *bound && (o_inc || !*inclusive)))
                )
            }),
        }
    }

    fn is_disjoint_from(&self, other: &Self) -> bool {
        let (Some(a_core), Some(b_core)) = (self.core(), other.core()) else {
            return true;
        };
        if a_core != b_core {
            return true;
        }
        match (self, other) {
            (Self::None, _) | (_, Self::None) => true,
            (Self::Exact(a), Self::Exact(b)) => a != b,
            (Self::Exact(v), Self::AtLeast { bound, inclusive })
            | (Self::AtLeast { bound, inclusive }, Self::Exact(v)) => {
                if *inclusive {
                    v < bound
                } else {
                    v <= bound
                }
            }
            (Self::Exact(v), Self::AtMost { bound, inclusive })
            | (Self::AtMost { bound, inclusive }, Self::Exact(v)) => {
                if *inclusive {
                    v > bound
                } else {
                    v >= bound
                }
            }
            (
                Self::AtLeast {
                    bound: lo,
                    inclusive: lo_inc,
                },
                Self::AtMost {
                    bound: hi,
                    inclusive: hi_inc,
                },
            )
            | (
                Self::AtMost {
                    bound: hi,
                    inclusive: hi_inc,
                },
                Self::AtLeast {
                    bound: lo,
                    inclusive: lo_inc,
                },
            ) => lo > hi || (lo == hi && !(*lo_inc && *hi_inc)),
            (Self::AtLeast { .. }, Self::AtLeast { .. })
            | (Self::AtMost { .. }, Self::AtMost { .. }) => false,
        }
    }
}

impl SimpleComparator {
    fn stable_interval(&self) -> Option<StableInterval> {
        const MIN_TUPLE: CoreTuple = (0, 0, 0);
        const MAX_TUPLE: CoreTuple = (u64::MAX, u64::MAX, u64::MAX);
        let (start, end) = match self {
            Self::Any => (MIN_TUPLE, MAX_TUPLE),
            Self::Exact(target) => {
                if target.is_prerelease() {
                    return None;
                }
                let t = (target.major(), target.minor(), target.patch());
                (t, t)
            }
            Self::HalfOpen {
                lower,
                upper,
                lower_inclusive,
                upper_inclusive,
            } => {
                let lower_tuple = (lower.major(), lower.minor(), lower.patch());
                let start = if lower.is_prerelease() || *lower_inclusive {
                    lower_tuple
                } else {
                    next_core_tuple(lower_tuple)?
                };
                let end = if *upper_inclusive {
                    *upper
                } else {
                    prev_core_tuple(*upper)?
                };
                (start, end)
            }
            Self::Gte(lower) => ((lower.major(), lower.minor(), lower.patch()), MAX_TUPLE),
            Self::Gt(lower) => {
                let lower_tuple = (lower.major(), lower.minor(), lower.patch());
                let start = if lower.is_prerelease() {
                    lower_tuple
                } else {
                    next_core_tuple(lower_tuple)?
                };
                (start, MAX_TUPLE)
            }
            Self::Lte(upper) => {
                let upper_tuple = (upper.major(), upper.minor(), upper.patch());
                let end = if upper.is_prerelease() {
                    prev_core_tuple(upper_tuple)?
                } else {
                    upper_tuple
                };
                (MIN_TUPLE, end)
            }
            Self::Lt(upper) => {
                let end = prev_core_tuple((upper.major(), upper.minor(), upper.patch()))?;
                (MIN_TUPLE, end)
            }
            Self::BeforeTuple(major, minor, patch) => {
                let end = prev_core_tuple((*major, *minor, *patch))?;
                (MIN_TUPLE, end)
            }
        };
        (start <= end).then_some(StableInterval { start, end })
    }

    fn prerelease_set(&self) -> PreSet<'_> {
        match self {
            Self::Any | Self::BeforeTuple(..) => PreSet::None,
            Self::Exact(target) if target.is_prerelease() => PreSet::Exact(target),
            Self::Exact(_) => PreSet::None,
            Self::HalfOpen {
                lower,
                lower_inclusive,
                ..
            } if lower.is_prerelease() => PreSet::AtLeast {
                bound: lower,
                inclusive: *lower_inclusive,
            },
            Self::HalfOpen { .. } => PreSet::None,
            Self::Gte(lower) if lower.is_prerelease() => PreSet::AtLeast {
                bound: lower,
                inclusive: true,
            },
            Self::Gte(_) => PreSet::None,
            Self::Gt(lower) if lower.is_prerelease() => PreSet::AtLeast {
                bound: lower,
                inclusive: false,
            },
            Self::Gt(_) => PreSet::None,
            Self::Lte(upper) if upper.is_prerelease() => PreSet::AtMost {
                bound: upper,
                inclusive: true,
            },
            Self::Lte(_) => PreSet::None,
            Self::Lt(upper) if upper.is_prerelease() => PreSet::AtMost {
                bound: upper,
                inclusive: false,
            },
            Self::Lt(_) => PreSet::None,
        }
    }
}

fn try_parse_fast_range(trimmed: &str) -> Option<RangeMatcher> {
    if trimmed.is_empty()
        || trimmed.len() > node_semver::MAX_LENGTH
        || !contains_only_range_characters(trimmed)
    {
        return None;
    }
    if trimmed.contains("||") {
        let mut comps = Vec::with_capacity(2);
        for branch in trimmed.split("||") {
            let branch = branch.trim_matches([' ', '\t']);
            if branch.is_empty() {
                return None;
            }
            comps.push(try_parse_fast_branch(branch)?);
        }
        if comps.len() == 1 {
            return Some(RangeMatcher::Single(comps.pop()?));
        }
        return Some(RangeMatcher::Disjunction(comps.into_boxed_slice()));
    }
    Some(RangeMatcher::Single(try_parse_fast_branch(trimmed)?))
}

fn try_parse_fast_branch(branch: &str) -> Option<SimpleComparator> {
    if let Some(comp) = try_parse_simple_token(branch) {
        return Some(comp);
    }
    // Split strictly on space/tab (matching `contains_only_range_characters`) and fold
    // standalone operator tokens like `>= 1.0.0 < 2.0.0` into up to two comparators.
    let mut raw_tokens = branch.split([' ', '\t']).filter(|token| !token.is_empty());
    let mut comps = [None, None];
    let mut count = 0usize;
    while let Some(token) = raw_tokens.next() {
        if token == "-" || count >= 2 {
            return None;
        }
        let parsed = if matches!(token, ">=" | "<=" | ">" | "<" | "^" | "~" | "=") {
            let operand = raw_tokens.next()?;
            if operand.is_empty() || !operand.as_bytes()[0].is_ascii_digit() {
                return None;
            }
            let mut combined = String::with_capacity(token.len() + operand.len());
            combined.push_str(token);
            combined.push_str(operand);
            try_parse_simple_token(&combined)?
        } else {
            try_parse_simple_token(token)?
        };
        comps[count] = Some(parsed);
        count += 1;
    }
    match (comps[0].take(), comps[1].take()) {
        (Some(single), None) => Some(single),
        (Some(left), Some(right)) => combine_two_comparators(left, right),
        _ => None,
    }
}

fn combine_two_comparators(
    left: SimpleComparator,
    right: SimpleComparator,
) -> Option<SimpleComparator> {
    let (lower, lower_inclusive) = match left {
        SimpleComparator::Gte(lower) => (lower, true),
        SimpleComparator::Gt(lower) => (lower, false),
        _ => return None,
    };
    let lower_tuple = (lower.major(), lower.minor(), lower.patch());
    match right {
        SimpleComparator::Lt(upper) if !upper.is_prerelease() => {
            let upper_tuple = (upper.major(), upper.minor(), upper.patch());
            (lower_tuple < upper_tuple).then_some(SimpleComparator::HalfOpen {
                lower,
                upper: upper_tuple,
                lower_inclusive,
                upper_inclusive: false,
            })
        }
        SimpleComparator::Lte(upper) if !upper.is_prerelease() => {
            let upper_tuple = (upper.major(), upper.minor(), upper.patch());
            let valid = if lower_inclusive {
                lower_tuple <= upper_tuple
            } else {
                lower_tuple < upper_tuple
            };
            valid.then_some(SimpleComparator::HalfOpen {
                lower,
                upper: upper_tuple,
                lower_inclusive,
                upper_inclusive: true,
            })
        }
        SimpleComparator::BeforeTuple(u0, u1, u2) => {
            (lower_tuple < (u0, u1, u2)).then_some(SimpleComparator::HalfOpen {
                lower,
                upper: (u0, u1, u2),
                lower_inclusive,
                upper_inclusive: false,
            })
        }
        _ => None,
    }
}

fn try_parse_simple_token(token: &str) -> Option<SimpleComparator> {
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if matches!(token, "*" | "x" | "X") {
        return Some(SimpleComparator::Any);
    }
    let bytes = token.as_bytes();
    let (op, rest) = match bytes {
        [b'>', b'=', ..] => (">=", &token[2..]),
        [b'<', b'=', ..] => ("<=", &token[2..]),
        [b'^', ..] => ("^", &token[1..]),
        [b'~', ..] => ("~", &token[1..]),
        [b'=', ..] => ("=", &token[1..]),
        [b'>', ..] => (">", &token[1..]),
        [b'<', ..] => ("<", &token[1..]),
        _ => ("", token),
    };
    if rest.is_empty() {
        return None;
    }
    // Reject stacked operators (`==`, `~>`, `>=<`, etc.) and let fallback validate.
    let first = rest.as_bytes()[0];
    if !first.is_ascii_digit() {
        return None;
    }

    // Fast path 1: Full canonical `M.m.p[-pre][+build]`.
    if let Some(version) = parse_canonical(rest) {
        return match op {
            "" | "=" => Some(SimpleComparator::Exact(version)),
            ">=" => Some(SimpleComparator::Gte(version)),
            ">" => Some(SimpleComparator::Gt(version)),
            "<=" => Some(SimpleComparator::Lte(version)),
            "<" => Some(SimpleComparator::Lt(version)),
            "^" => {
                let (maj, min, pat) = (version.major(), version.minor(), version.patch());
                let upper = if maj > 0 {
                    (checked_safe_inc(maj)?, 0, 0)
                } else if min > 0 {
                    (0, checked_safe_inc(min)?, 0)
                } else {
                    (0, 0, checked_safe_inc(pat)?)
                };
                Some(SimpleComparator::HalfOpen {
                    lower: version.without_build(),
                    upper,
                    lower_inclusive: true,
                    upper_inclusive: false,
                })
            }
            "~" => {
                let (maj, min) = (version.major(), version.minor());
                Some(SimpleComparator::HalfOpen {
                    lower: version.without_build(),
                    upper: (maj, checked_safe_inc(min)?, 0),
                    lower_inclusive: true,
                    upper_inclusive: false,
                })
            }
            _ => None,
        };
    }

    // Fast path 2: 1- or 2-component numeric partial (`^18`, `^18.2`, `~1.2`, `>=18`, `18.x`, etc.)
    // without prerelease/build suffixes.
    if rest.contains('-') || rest.contains('+') {
        return None;
    }
    let mut parts = rest.split('.');
    let major = parse_safe_semver_u64(parts.next()?)?;
    let minor_part = parts.next();
    let patch_part = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let (minor_opt, is_major_only) = match (minor_part, patch_part) {
        (None, None) => (None, true),
        (Some("x" | "X" | "*"), None) => (None, true),
        (Some("x" | "X" | "*"), Some("x" | "X" | "*")) => (None, true),
        (Some(m), None) => (Some(parse_safe_semver_u64(m)?), false),
        (Some(m), Some("x" | "X" | "*")) => (Some(parse_safe_semver_u64(m)?), false),
        _ => return None,
    };

    if is_major_only {
        match op {
            "" | "=" | "^" | "~" => Some(SimpleComparator::HalfOpen {
                lower: Version::new(major, 0, 0),
                upper: (checked_safe_inc(major)?, 0, 0),
                lower_inclusive: true,
                upper_inclusive: false,
            }),
            ">=" => Some(SimpleComparator::Gte(Version::new(major, 0, 0))),
            ">" => Some(SimpleComparator::Gte(Version::new(
                checked_safe_inc(major)?,
                0,
                0,
            ))),
            "<=" => Some(SimpleComparator::BeforeTuple(
                checked_safe_inc(major)?,
                0,
                0,
            )),
            "<" => Some(SimpleComparator::BeforeTuple(major, 0, 0)),
            _ => None,
        }
    } else {
        let minor = minor_opt?;
        match op {
            "" | "=" | "~" => Some(SimpleComparator::HalfOpen {
                lower: Version::new(major, minor, 0),
                upper: (major, checked_safe_inc(minor)?, 0),
                lower_inclusive: true,
                upper_inclusive: false,
            }),
            "^" => {
                let upper = if major > 0 {
                    (checked_safe_inc(major)?, 0, 0)
                } else {
                    (0, checked_safe_inc(minor)?, 0)
                };
                Some(SimpleComparator::HalfOpen {
                    lower: Version::new(major, minor, 0),
                    upper,
                    lower_inclusive: true,
                    upper_inclusive: false,
                })
            }
            ">=" => Some(SimpleComparator::Gte(Version::new(major, minor, 0))),
            ">" => Some(SimpleComparator::Gte(Version::new(
                major,
                checked_safe_inc(minor)?,
                0,
            ))),
            "<=" => Some(SimpleComparator::BeforeTuple(
                major,
                checked_safe_inc(minor)?,
                0,
            )),
            "<" => Some(SimpleComparator::BeforeTuple(major, minor, 0)),
            _ => None,
        }
    }
}

#[inline]
fn parse_safe_semver_u64(part: &str) -> Option<u64> {
    let value = parse_ascii_u64(part.as_bytes())?;
    (value <= node_semver::MAX_SAFE_INTEGER).then_some(value)
}

#[inline]
fn checked_safe_inc(value: u64) -> Option<u64> {
    let next = value.checked_add(1)?;
    (next <= node_semver::MAX_SAFE_INTEGER).then_some(next)
}

/// A version requirement (range) that versions can be matched against.
///
/// Supports the full npm range syntax:
/// - Exact: `1.2.3`
/// - Caret: `^1.2.3` (compatible with version)
/// - Tilde: `~1.2.3` (patch-level changes)
/// - Comparison: `>=1.0.0`, `<2.0.0`, `>=1.0.0 <2.0.0`
/// - OR: `^1.0.0 || ^2.0.0`
/// - Wildcard: `*`, `1.x`, `1.2.x`
/// - Hyphen ranges: `1.0.0 - 2.0.0`
#[derive(Debug, Clone)]
pub struct VersionReq {
    inner: CompactRange,
    /// Original string for display.
    original: String,
}

impl VersionReq {
    /// Parse a version range string.
    ///
    /// # Examples
    /// ```
    /// use lpm_semver::VersionReq;
    ///
    /// let range = VersionReq::parse("^1.0.0").unwrap();
    /// let range = VersionReq::parse(">=1.0.0 <2.0.0").unwrap();
    /// let range = VersionReq::parse("^1.0.0 || ^2.0.0").unwrap();
    /// let range = VersionReq::parse("*").unwrap();
    /// ```
    pub fn parse(input: &str) -> Result<Self, LpmError> {
        let trimmed = input.trim();
        let inner = CompactRange::parse(input)?;
        Ok(VersionReq {
            inner,
            original: trimmed.to_string(),
        })
    }

    /// Check if a version satisfies this range.
    #[inline]
    pub fn matches(&self, version: &Version) -> bool {
        self.inner.matches(version)
    }

    /// Returns the original range string as provided to parse().
    #[inline]
    pub fn original(&self) -> &str {
        &self.original
    }
}

/// Parse an npm semver range through LPM's defensive wrapper around `node-semver`.
pub fn parse_node_semver_range(input: &str) -> Result<node_semver::Range, LpmError> {
    let trimmed = input.trim();
    if is_canonical_single_comparator(trimmed) {
        return parse_normalized_node_semver_range(input, trimmed);
    }
    if !contains_only_range_characters(trimmed) {
        return Err(LpmError::InvalidVersionRange(format!(
            "{input}: contains unsupported semver range characters"
        )));
    }
    if has_invalid_range_token(trimmed) {
        return Err(LpmError::InvalidVersionRange(format!(
            "{input}: invalid range token"
        )));
    }
    let has_wildcard_char = trimmed
        .bytes()
        .any(|byte| matches!(byte, b'*' | b'x' | b'X'));
    if has_wildcard_char {
        if has_malformed_wildcard_range_operator(trimmed) {
            return Err(LpmError::InvalidVersionRange(format!(
                "{input}: invalid wildcard range"
            )));
        }
        if has_malformed_wildcard_comparator(trimmed) {
            return Err(LpmError::InvalidVersionRange(format!(
                "{input}: invalid wildcard comparator"
            )));
        }
    }
    let parse_input = normalize_range_input(trimmed);
    parse_normalized_node_semver_range(input, parse_input.as_ref())
}

/// Fast-path recognizer for single-token canonical comparators like `^1.2.3`,
/// `~1.2.3`, `1.2.3`, `=1.2.3`, `>=1.2.3`, `<=1.2.3`, `>1.2.3`, `<1.2.3`
/// where all three numeric components are plain ASCII integers within
/// `node_semver::MAX_SAFE_INTEGER`. These never require wildcard/hyphen
/// normalization and cannot contain malformed tokens.
fn is_canonical_single_comparator(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.len() > node_semver::MAX_LENGTH {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let rest = match bytes {
        [b'>', b'=', tail @ ..] | [b'<', b'=', tail @ ..] => tail,
        [b'^' | b'~' | b'=' | b'>' | b'<', tail @ ..] => tail,
        _ => bytes,
    };
    let mut parts = rest.split(|byte| *byte == b'.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    is_valid_ascii_semver_int(major)
        && is_valid_ascii_semver_int(minor)
        && is_valid_ascii_semver_int(patch)
}

fn is_valid_ascii_semver_int(digits: &[u8]) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut value = 0u64;
    for &byte in digits {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return false;
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(digit)))
        else {
            return false;
        };
        value = next;
    }
    value <= node_semver::MAX_SAFE_INTEGER
}

fn parse_normalized_node_semver_range(
    original: &str,
    normalized: &str,
) -> Result<node_semver::Range, LpmError> {
    let parsed = std::panic::catch_unwind(|| node_semver::Range::parse(normalized))
        .map_err(|_| LpmError::InvalidVersionRange(format!("{original}: invalid range")))?;
    parsed.map_err(|e| LpmError::InvalidVersionRange(format!("{original}: {e}")))
}

fn normalize_range_input(input: &str) -> Cow<'_, str> {
    // The Rust node_semver crate has rough edges around npm wildcard
    // operators; normalize those forms before they reach the parser.
    if let Some(normalized) = normalize_wildcard_hyphen(input) {
        Cow::Owned(normalized)
    } else if let Some(normalized) = normalize_wildcard_comparator(input) {
        Cow::Owned(normalized)
    } else if let Some(normalized) = normalize_wildcard_range_operators(input) {
        Cow::Owned(normalized)
    } else {
        Cow::Borrowed(input)
    }
}

#[derive(Clone, Copy)]
enum WildcardPart {
    Number(u64),
    Wildcard,
}

fn normalize_wildcard_comparator(input: &str) -> Option<String> {
    let (operator, operand) = split_comparator(input);
    normalize_wildcard_comparator_operand(operator, operand)
}

fn normalize_wildcard_comparator_operand(operator: &str, operand: &str) -> Option<String> {
    let partial = parse_wildcard_partial(operand)?;
    if !partial.has_wildcard_or_missing() {
        return None;
    }
    if matches!(partial.major, WildcardPart::Wildcard) {
        return match operator {
            "" | "=" | ">=" | "<=" => Some("*".to_string()),
            "<" | ">" => Some("<0.0.0-0".to_string()),
            _ => None,
        };
    }
    let lower = partial.lower_bound();
    let upper = partial.upper_exclusive_bound()?;

    match operator {
        "" | "=" => Some(format!(
            ">={}.{}.{} <{}.{}.{}-0",
            lower.0, lower.1, lower.2, upper.0, upper.1, upper.2
        )),
        "<=" => Some(format!("<{}.{}.{}-0", upper.0, upper.1, upper.2)),
        "<" => Some(format!("<{}.{}.{}-0", lower.0, lower.1, lower.2)),
        ">=" => Some(format!(">={}.{}.{}", lower.0, lower.1, lower.2)),
        ">" => Some(format!(">={}.{}.{}", upper.0, upper.1, upper.2)),
        _ => None,
    }
}

fn normalize_wildcard_hyphen(input: &str) -> Option<String> {
    let (left, right) = split_hyphen_bounds(input)?;
    normalize_hyphen_bounds(left, right)
}

#[derive(Clone, Copy)]
struct HyphenBound<'a> {
    operand: &'a str,
    equality: bool,
}

fn split_hyphen_bounds(input: &str) -> Option<(HyphenBound<'_>, HyphenBound<'_>)> {
    let mut tokens = input.split_whitespace();
    let left = take_hyphen_bound(&mut tokens)?;
    if tokens.next()? != "-" {
        return None;
    }
    let right = take_hyphen_bound(&mut tokens)?;
    if tokens.next().is_some() {
        return None;
    }
    Some((left, right))
}

fn take_hyphen_bound<'a>(tokens: &mut std::str::SplitWhitespace<'a>) -> Option<HyphenBound<'a>> {
    let token = tokens.next()?;
    let operand = if token == "=" { tokens.next()? } else { token };
    let version_then_equality = operand.strip_prefix("v=");
    Some(HyphenBound {
        operand: version_then_equality.unwrap_or_else(|| operand.trim_start_matches('=')),
        equality: token.starts_with('=') || version_then_equality.is_some(),
    })
}

fn normalize_hyphen_bounds(left: HyphenBound<'_>, right: HyphenBound<'_>) -> Option<String> {
    let left = normalize_hyphen_bound(left, true)?;
    let right = normalize_hyphen_bound(right, false)?;
    if !left.is_empty() && !right.is_empty() {
        let (_, lower) = split_comparator(&left);
        let (operator, upper) = split_comparator(&right);
        let lower = node_semver::Version::parse(lower).ok()?;
        let upper = node_semver::Version::parse(upper).ok()?;
        if lower > upper || (lower == upper && operator == "<") {
            return Some("<0.0.0-0".to_string());
        }
    }
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Some("*".to_string()),
        (false, true) => Some(left),
        (true, false) => Some(right),
        (false, false) => Some(format!("{left} {right}")),
    }
}

fn normalize_hyphen_bound(bound: HyphenBound<'_>, is_lower: bool) -> Option<String> {
    let input = bound.operand;
    if let Some(partial) = parse_wildcard_partial(input) {
        if bound.equality && !partial.has_wildcard_or_missing() {
            return None;
        }
        if matches!(partial.major, WildcardPart::Wildcard) {
            return Some(String::new());
        }
        if is_lower {
            let lower = partial.lower_bound();
            return Some(format!(">={}.{}.{}", lower.0, lower.1, lower.2));
        }
        if let Some(upper) = partial.exact_bound() {
            return Some(format!("<={}.{}.{}", upper.0, upper.1, upper.2));
        }
        let upper = partial.upper_exclusive_bound()?;
        return Some(format!("<{}.{}.{}-0", upper.0, upper.1, upper.2));
    }
    let version = node_semver::Version::parse(input).ok()?;
    if bound.equality && (is_lower || !version.is_prerelease()) {
        return None;
    }
    Some(format!("{}{version}", if is_lower { ">=" } else { "<=" }))
}

fn split_comparator(input: &str) -> (&'static str, &str) {
    let trimmed = input.trim();
    for operator in ["<=", ">=", "<", ">", "="] {
        if let Some(rest) = trimmed.strip_prefix(operator) {
            return (operator, rest.trim_start().trim_start_matches('='));
        }
    }
    ("", trimmed)
}

fn has_invalid_range_token(input: &str) -> bool {
    for disjunct in input.split("||") {
        if disjunct.split_whitespace().any(|token| token == "-") {
            if normalize_wildcard_hyphen(disjunct).is_none() {
                return true;
            }
            continue;
        }
        let mut previous = None;
        let mut tokens = disjunct.split_whitespace().peekable();
        while let Some(token) = tokens.next() {
            if is_operator_only_token(token) && tokens.peek().is_none() {
                return true;
            }
            if previous == Some("~>") && token == "=" {
                return true;
            }
            if previous
                .is_some_and(|token: &str| is_range_operator_token(token.trim_end_matches('=')))
                && is_comparison_operator(token)
                && token != "="
            {
                return true;
            }
            if previous.is_some_and(is_comparison_operator) && is_comparison_operator(token) {
                return true;
            }
            if previous.is_some_and(is_comparison_operator)
                && token.starts_with("==")
                && node_semver::Version::parse(token.trim_start_matches('=')).is_ok()
            {
                return true;
            }
            if previous.is_some_and(|token: &str| {
                is_comparison_operator(token)
                    || is_range_operator_token(token.trim_end_matches('='))
            }) && token.starts_with(['<', '>', '^', '~'])
            {
                return true;
            }
            let operand = split_comparator(strip_range_operator(token)).1;
            let normalized_operand = strip_loose_version_equality(operand);
            if !operand.is_empty()
                && operand != "-"
                && ((parse_wildcard_partial(normalized_operand).is_none()
                    && node_semver::Version::parse(normalized_operand).is_err())
                    || is_malformed_wildcard_operand(operand)
                    || normalized_operand
                        .bytes()
                        .any(|byte| matches!(byte, b'<' | b'>' | b'=' | b'^' | b'~'))
                    || normalized_operand
                        .bytes()
                        .all(|byte| !byte.is_ascii_alphanumeric() && byte != b'*'))
            {
                return true;
            }
            previous = Some(token);
        }
    }
    false
}

fn is_operator_only_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| matches!(byte, b'<' | b'>' | b'=' | b'^' | b'~'))
}

fn is_comparison_operator(token: &str) -> bool {
    matches!(token, "<" | ">" | "<=" | ">=")
        || (!token.is_empty() && token.bytes().all(|byte| byte == b'='))
}

fn has_malformed_wildcard_range_operator(input: &str) -> bool {
    for disjunct in input.split("||") {
        let mut pending_range_operator = false;
        for token in disjunct.split_whitespace() {
            if pending_range_operator {
                if is_malformed_wildcard_operand(token) {
                    return true;
                }
                pending_range_operator = false;
                continue;
            }
            let Some(operand) = range_operator_operand(token) else {
                continue;
            };
            if operand.is_empty() {
                pending_range_operator = true;
                continue;
            }
            if is_malformed_wildcard_operand(operand) {
                return true;
            }
        }
    }
    false
}

fn normalize_wildcard_range_operators(input: &str) -> Option<String> {
    let mut changed = false;
    let mut disjuncts: Option<Vec<Cow<'_, str>>> = None;
    for (index, raw_disjunct) in input.split("||").enumerate() {
        let trimmed = raw_disjunct.trim();
        let mut local_changed = false;
        let normalized = normalize_wildcard_operator_disjunct(trimmed, &mut local_changed);
        if local_changed {
            changed = true;
            let vec = disjuncts.get_or_insert_with(|| {
                input
                    .split("||")
                    .take(index)
                    .map(|prev| Cow::Borrowed(prev.trim()))
                    .collect()
            });
            vec.push(normalized);
        } else if let Some(vec) = disjuncts.as_mut() {
            vec.push(normalized);
        }
    }
    if !changed {
        return None;
    }
    let disjuncts = disjuncts?;
    if disjuncts.iter().any(|disjunct| disjunct == "*")
        && !disjuncts.iter().any(|disjunct| disjunct.contains('-'))
    {
        Some("*".to_string())
    } else {
        Some(disjuncts.join(" || "))
    }
}

fn normalize_wildcard_operator_disjunct<'a>(disjunct: &'a str, changed: &mut bool) -> Cow<'a, str> {
    if let Some(range) = normalize_wildcard_hyphen(disjunct) {
        *changed = true;
        return Cow::Owned(range);
    }
    let mut local_changed = false;
    let mut normalized: Vec<Cow<'a, str>> = Vec::new();
    let mut tokens = disjunct.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        let range_operator = token.trim_end_matches('=');
        if is_range_operator_token(range_operator) {
            let mut operand = tokens.peek().copied().unwrap_or_default();
            if operand == "=" {
                tokens.next();
                operand = tokens.peek().copied().unwrap_or_default();
            }
            if !operand.is_empty() {
                tokens.next();
                local_changed = true;
                let operand = operand.trim_start_matches('=');
                normalized.push(if is_valid_wildcard_operand(operand) {
                    Cow::Borrowed("*")
                } else {
                    Cow::Owned(format!("{range_operator}{operand}"))
                });
                continue;
            }
        }
        let (operator, operand) = split_comparator(token);
        let candidate_operand = if operand.is_empty() {
            tokens.peek().copied().unwrap_or_default()
        } else {
            operand
        }
        .trim_start_matches('=');
        if !operator.is_empty()
            && let Some(range) = normalize_wildcard_comparator_operand(operator, candidate_operand)
        {
            if operand.is_empty() {
                tokens.next();
            }
            local_changed = true;
            normalized.push(Cow::Owned(range));
            continue;
        }
        if let Some(operand) = range_operator_operand(token) {
            if is_valid_wildcard_operand(operand) {
                local_changed = true;
                normalized.push(Cow::Borrowed("*"));
                continue;
            }
            if token.contains('=') {
                local_changed = true;
                let operator = if token.starts_with('^') { "^" } else { "~" };
                normalized.push(Cow::Owned(format!("{operator}{operand}")));
                continue;
            }
        }
        if token == "<0.0.0-0" {
            *changed = true;
            return Cow::Borrowed("<0.0.0-0");
        }
        normalized.push(Cow::Borrowed(token));
    }
    if normalized.iter().any(|token| token == "<0.0.0-0") {
        *changed = true;
        return Cow::Borrowed("<0.0.0-0");
    }
    if !local_changed {
        return Cow::Borrowed(disjunct);
    }
    *changed = true;
    normalized.retain(|token| token != "*");
    if normalized.is_empty() {
        Cow::Borrowed("*")
    } else {
        Cow::Owned(normalized.join(" "))
    }
}

fn is_range_operator_token(token: &str) -> bool {
    matches!(token, "^" | "~" | "~>")
}

fn range_operator_operand(token: &str) -> Option<&str> {
    token
        .strip_prefix("~>")
        .or_else(|| token.strip_prefix('^'))
        .or_else(|| token.strip_prefix('~'))
        .map(|operand| strip_loose_version_equality(operand.trim_start_matches('=')))
}

fn has_malformed_wildcard_comparator(input: &str) -> bool {
    for disjunct in input.split("||") {
        let mut pending_operator = false;
        for token in disjunct.split_whitespace() {
            let token = strip_range_operator(token);
            if pending_operator {
                if is_malformed_wildcard_operand(token) {
                    return true;
                }
                pending_operator = false;
                continue;
            }
            let (operator, operand) = split_comparator(token);
            if operator.is_empty() {
                continue;
            }
            if operand.is_empty() {
                pending_operator = true;
                continue;
            }
            if is_malformed_wildcard_operand(operand) {
                return true;
            }
        }
    }
    false
}

fn strip_range_operator(token: &str) -> &str {
    let token = token.strip_prefix("~>").unwrap_or(token);
    token
        .strip_prefix('^')
        .or_else(|| token.strip_prefix('~'))
        .unwrap_or(token)
}

fn is_malformed_wildcard_operand(input: &str) -> bool {
    starts_like_wildcard(input) && parse_wildcard_partial(input).is_none()
}

fn is_valid_wildcard_operand(input: &str) -> bool {
    starts_like_wildcard(input) && parse_wildcard_partial(input).is_some()
}

fn starts_like_wildcard(input: &str) -> bool {
    let input = strip_loose_version_equality(input);
    let input = input.strip_prefix('v').unwrap_or(input);
    matches!(input.as_bytes().first(), Some(b'*' | b'x' | b'X'))
}

struct WildcardPartial {
    major: WildcardPart,
    minor: Option<WildcardPart>,
    patch: Option<WildcardPart>,
}

impl WildcardPartial {
    fn has_wildcard_or_missing(&self) -> bool {
        matches!(self.major, WildcardPart::Wildcard)
            || self.minor.is_none()
            || matches!(self.minor, Some(WildcardPart::Wildcard))
            || self.patch.is_none()
            || matches!(self.patch, Some(WildcardPart::Wildcard))
    }

    fn lower_bound(&self) -> (u64, u64, u64) {
        let major = part_number_or_zero(self.major);
        let minor = self.minor.map_or(0, part_number_or_zero);
        let patch = self.patch.map_or(0, part_number_or_zero);
        (major, minor, patch)
    }

    fn upper_exclusive_bound(&self) -> Option<(u64, u64, u64)> {
        match (self.major, self.minor, self.patch) {
            (WildcardPart::Wildcard, _, _) => None,
            (WildcardPart::Number(major), None | Some(WildcardPart::Wildcard), _) => {
                Some((major.checked_add(1)?, 0, 0))
            }
            (
                WildcardPart::Number(major),
                Some(WildcardPart::Number(minor)),
                None | Some(WildcardPart::Wildcard),
            ) => Some((major, minor.checked_add(1)?, 0)),
            _ => None,
        }
    }

    fn exact_bound(&self) -> Option<(u64, u64, u64)> {
        match (self.major, self.minor, self.patch) {
            (
                WildcardPart::Number(major),
                Some(WildcardPart::Number(minor)),
                Some(WildcardPart::Number(patch)),
            ) => Some((major, minor, patch)),
            _ => None,
        }
    }
}

fn part_number_or_zero(part: WildcardPart) -> u64 {
    match part {
        WildcardPart::Number(value) => value,
        WildcardPart::Wildcard => 0,
    }
}

fn parse_wildcard_partial(input: &str) -> Option<WildcardPartial> {
    let token = input.trim();
    if token.is_empty()
        || token.split_whitespace().count() != 1
        || token.contains('-')
        || token.contains('+')
    {
        return None;
    }

    let token = strip_loose_version_equality(token);
    let token = token.strip_prefix('v').unwrap_or(token);
    let mut parts = token.split('.');
    let major = parse_wildcard_part(parts.next()?)?;
    let minor = match parts.next() {
        Some(part) => Some(parse_wildcard_part(part)?),
        None => None,
    };
    let patch = match parts.next() {
        Some(part) => Some(parse_wildcard_part(part)?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    if !wildcard_hierarchy_is_valid(major, minor, patch) {
        return None;
    }

    Some(WildcardPartial {
        major,
        minor,
        patch,
    })
}

fn strip_loose_version_equality(input: &str) -> &str {
    input.strip_prefix("v=").unwrap_or(input)
}

fn wildcard_hierarchy_is_valid(
    major: WildcardPart,
    minor: Option<WildcardPart>,
    patch: Option<WildcardPart>,
) -> bool {
    if matches!(major, WildcardPart::Wildcard) {
        return minor.is_none_or(|part| matches!(part, WildcardPart::Wildcard))
            && patch.is_none_or(|part| matches!(part, WildcardPart::Wildcard));
    }
    if matches!(minor, Some(WildcardPart::Wildcard)) {
        return patch.is_none_or(|part| matches!(part, WildcardPart::Wildcard));
    }
    true
}

fn parse_wildcard_part(part: &str) -> Option<WildcardPart> {
    match part {
        "*" | "x" | "X" => Some(WildcardPart::Wildcard),
        _ => part.parse::<u64>().ok().map(WildcardPart::Number),
    }
}

fn contains_only_range_characters(input: &str) -> bool {
    input.bytes().all(|byte| {
        matches!(
            byte,
            b'0'..=b'9'
                | b'a'..=b'z'
                | b'A'..=b'Z'
                | b' '
                | b'\t'
                | b'.'
                | b'-'
                | b'+'
                | b'*'
                | b'<'
                | b'>'
                | b'='
                | b'~'
                | b'^'
                | b'|'
        )
    })
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.original)
    }
}

impl PartialEq for VersionReq {
    fn eq(&self, other: &Self) -> bool {
        if self.original == other.original {
            return true;
        }
        match (
            parse_node_semver_range(&self.original),
            parse_node_semver_range(&other.original),
        ) {
            (Ok(left), Ok(right)) => left.to_string() == right.to_string(),
            _ => false,
        }
    }
}

impl Eq for VersionReq {}

impl Serialize for VersionReq {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.original)
    }
}

impl<'de> Deserialize<'de> for VersionReq {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        VersionReq::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn r(s: &str) -> VersionReq {
        VersionReq::parse(s).unwrap()
    }

    // --- Caret ranges (^) ---
    // ^1.2.3 := >=1.2.3 <2.0.0
    // ^0.2.3 := >=0.2.3 <0.3.0
    // ^0.0.3 := >=0.0.3 <0.0.4

    #[test]
    fn caret_major() {
        let range = r("^1.2.3");
        assert!(range.matches(&v("1.2.3")));
        assert!(range.matches(&v("1.9.9")));
        assert!(!range.matches(&v("2.0.0")));
        assert!(!range.matches(&v("1.2.2")));
    }

    #[test]
    fn caret_minor_zero() {
        let range = r("^0.2.3");
        assert!(range.matches(&v("0.2.3")));
        assert!(range.matches(&v("0.2.9")));
        assert!(!range.matches(&v("0.3.0")));
    }

    #[test]
    fn caret_patch_zero() {
        let range = r("^0.0.3");
        assert!(range.matches(&v("0.0.3")));
        assert!(!range.matches(&v("0.0.4")));
    }

    // --- Tilde ranges (~) ---
    // ~1.2.3 := >=1.2.3 <1.3.0
    // ~0.2.3 := >=0.2.3 <0.3.0

    #[test]
    fn tilde_range() {
        let range = r("~1.2.3");
        assert!(range.matches(&v("1.2.3")));
        assert!(range.matches(&v("1.2.9")));
        assert!(!range.matches(&v("1.3.0")));
    }

    #[test]
    fn tilde_wildcard_matches_stable_versions_without_panicking() {
        let range = r("~x");
        assert!(range.matches(&v("0.0.9")));
        assert!(range.matches(&v("1.2.3")));
        assert_eq!(range.original(), "~x");
    }

    #[test]
    fn caret_wildcard_matches_stable_versions() {
        let range = r("^x");
        assert!(range.matches(&v("0.0.9")));
        assert!(range.matches(&v("1.2.3")));
        assert_eq!(range.original(), "^x");
    }

    #[test]
    fn wildcard_range_operators_are_valid_in_compound_ranges() {
        let or_with_caret_wildcard = r("^x || ^1.0.0");
        assert!(or_with_caret_wildcard.matches(&v("0.0.9")));
        assert!(or_with_caret_wildcard.matches(&v("4.2.0")));

        let or_with_tilde_wildcard = r("~x || 1.0.0");
        assert!(or_with_tilde_wildcard.matches(&v("0.0.9")));
        assert!(or_with_tilde_wildcard.matches(&v("4.2.0")));

        let compound_with_wildcard_identity = r(">=1.0.0 ~x");
        assert!(!compound_with_wildcard_identity.matches(&v("0.9.9")));
        assert!(compound_with_wildcard_identity.matches(&v("1.0.0")));
        assert!(compound_with_wildcard_identity.matches(&v("4.2.0")));

        let spaced_tilde_wildcard = r("~ x");
        assert!(spaced_tilde_wildcard.matches(&v("0.0.9")));
        assert!(spaced_tilde_wildcard.matches(&v("4.2.0")));

        let spaced_caret_wildcard = r("^ x");
        assert!(spaced_caret_wildcard.matches(&v("0.0.9")));
        assert!(spaced_caret_wildcard.matches(&v("4.2.0")));
    }

    // --- Comparison operators ---

    #[test]
    fn gte_range() {
        let range = r(">=1.0.0");
        assert!(range.matches(&v("1.0.0")));
        assert!(range.matches(&v("2.0.0")));
        assert!(!range.matches(&v("0.9.9")));
    }

    #[test]
    fn compound_range() {
        let range = r(">=1.0.0 <2.0.0");
        assert!(range.matches(&v("1.0.0")));
        assert!(range.matches(&v("1.9.9")));
        assert!(!range.matches(&v("2.0.0")));
        assert!(!range.matches(&v("0.9.9")));
    }

    // --- OR ranges (||) ---

    #[test]
    fn or_range() {
        let range = r("^1.0.0 || ^2.0.0");
        assert!(range.matches(&v("1.5.0")));
        assert!(range.matches(&v("2.5.0")));
        assert!(!range.matches(&v("3.0.0")));
    }

    // --- Wildcard ranges ---

    #[test]
    fn star_matches_everything() {
        let range = r("*");
        assert!(range.matches(&v("0.0.1")));
        assert!(range.matches(&v("999.999.999")));
    }

    #[test]
    fn x_range_minor() {
        let range = r("1.x");
        assert!(range.matches(&v("1.0.0")));
        assert!(range.matches(&v("1.9.9")));
        assert!(!range.matches(&v("2.0.0")));
    }

    #[test]
    fn x_range_patch() {
        let range = r("1.2.x");
        assert!(range.matches(&v("1.2.0")));
        assert!(range.matches(&v("1.2.9")));
        assert!(!range.matches(&v("1.3.0")));
    }

    #[test]
    fn comparator_wildcard_ranges_follow_npm_boundaries() {
        let at_most_minor = r("<=0.7.x");
        assert!(at_most_minor.matches(&v("0.7.2")));
        assert!(at_most_minor.matches(&v("0.6.2")));
        assert!(!at_most_minor.matches(&v("0.8.0")));

        let below_minor = r("<0.7.x");
        assert!(below_minor.matches(&v("0.6.9")));
        assert!(!below_minor.matches(&v("0.7.0")));

        let at_least_minor = r(">=0.7.x");
        assert!(at_least_minor.matches(&v("0.7.0")));
        assert!(at_least_minor.matches(&v("0.8.0")));
        assert!(!at_least_minor.matches(&v("0.6.9")));

        let above_minor = r(">0.7.x");
        assert!(above_minor.matches(&v("0.8.0")));
        assert!(!above_minor.matches(&v("0.7.9")));

        let exact_any = r("=*");
        assert!(exact_any.matches(&v("0.0.1")));
        assert!(exact_any.matches(&v("9.9.9")));
    }

    // --- Exact version ---

    #[test]
    fn exact_version() {
        let range = r("1.2.3");
        assert!(range.matches(&v("1.2.3")));
        assert!(!range.matches(&v("1.2.4")));
    }

    // --- Pre-release handling ---

    #[test]
    fn prerelease_only_matches_same_major_minor_patch() {
        // npm semver rule: pre-releases only match ranges that explicitly
        // include a pre-release on the same [major, minor, patch] tuple
        let range = r(">=1.0.0-alpha <1.0.0");
        assert!(range.matches(&v("1.0.0-beta")));
        assert!(!range.matches(&v("1.0.1-alpha")));
    }

    // --- Hyphen range ---

    #[test]
    fn hyphen_range() {
        let range = r("1.0.0 - 2.0.0");
        assert!(range.matches(&v("1.0.0")));
        assert!(range.matches(&v("1.5.0")));
        assert!(range.matches(&v("2.0.0")));
        assert!(!range.matches(&v("2.0.1")));
        assert!(!range.matches(&v("0.9.9")));
    }

    #[test]
    fn hyphen_wildcard_ranges_follow_npm_boundaries() {
        let unbounded_lower = r("x - 1.x");
        assert!(unbounded_lower.matches(&v("0.9.7")));
        assert!(unbounded_lower.matches(&v("1.9.7")));
        assert!(!unbounded_lower.matches(&v("2.0.0")));

        let unbounded_upper = r("1.0.0 - x");
        assert!(unbounded_upper.matches(&v("1.0.0")));
        assert!(unbounded_upper.matches(&v("1.9.7")));
        assert!(!unbounded_upper.matches(&v("0.9.9")));

        let partial_lower = r("1.x - x");
        assert!(partial_lower.matches(&v("1.0.0")));
        assert!(partial_lower.matches(&v("9.9.9")));
        assert!(!partial_lower.matches(&v("0.9.9")));
    }

    // --- Edge cases ---

    #[test]
    fn empty_string_rejected() {
        // node-semver crate rejects empty strings (npm CLI treats as "*").
        // This is acceptable — real package.json never has empty version ranges.
        assert!(VersionReq::parse("").is_err());
    }

    #[test]
    fn reject_invalid_range() {
        assert!(VersionReq::parse("not a range at all!!!").is_err());
    }

    #[test]
    fn malformed_wildcard_range_returns_error() {
        assert!(VersionReq::parse("=xx").is_err());
        assert!(VersionReq::parse("^1.0.0 ||=*3").is_err());
        assert!(VersionReq::parse("=x.1.00 .00 1 1").is_err());
        assert!(VersionReq::parse(". ~x\n").is_err());
        assert!(VersionReq::parse("~X0^.00").is_err());
        assert!(VersionReq::parse("~\tx~x\n\n").is_err());
    }

    #[test]
    fn embedded_range_operators_are_rejected_before_upstream_parsing() {
        for input in ["1>0.0 - =x", ">10.0>- =x", "1= x", "1.2>3", "1.0.0-alpha^1"] {
            assert!(has_invalid_range_token(input), "accepted {input:?}");
        }
    }

    #[test]
    fn repeated_comparison_operators_are_rejected_before_upstream_parsing() {
        for input in ["= = x", "= = *1.0-", "x- 9-x- 9- = = *1.0- = 1", "= === X"] {
            assert!(has_invalid_range_token(input), "accepted {input:?}");
        }
    }

    #[test]
    fn malformed_wildcard_operands_are_rejected_after_separated_equality() {
        for input in [">1 N 2 = =*2.", "^= = *1.0", "= =x-"] {
            assert!(has_invalid_range_token(input), "accepted {input:?}");
        }
    }

    #[test]
    fn non_version_comparator_operands_are_rejected_before_upstream_parsing() {
        for input in ["=v * -2", "=v", ">N", "1 N 2"] {
            assert!(has_invalid_range_token(input), "accepted {input:?}");
        }
    }

    #[test]
    fn separated_range_operators_reject_other_range_operators() {
        for input in ["~ > X", "~\t\t>\t\t\t X", "^ < x", "~ ^x", "~ === X"] {
            assert!(has_invalid_range_token(input), "accepted {input:?}");
        }
    }

    #[test]
    fn range_operators_without_operands_are_rejected() {
        for input in ["1 >=", "1 =", "1 ^", "1 ^=", "1 ~=", ">= || 1", "^= || 1"] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn separated_comparators_reject_repeated_equality_on_exact_versions() {
        for input in [
            ">= ==1.2.3",
            "= ==1.2.3",
            "1 >= ==1.2.3",
            "1 = ==1.2.3",
            ">= ==1.2.3-alpha",
        ] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input:?}");
        }
        assert!(VersionReq::parse(">= ==1").is_ok());
    }

    #[test]
    fn tilde_greater_equality_spacing_matches_npm() {
        for input in ["~> = 1.2.3", "~> = x", "~> = x || 1"] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input:?}");
        }
        for input in ["~> =1.2.3", "~> =x", "^ = 1.2.3", "~ = 1.2.3"] {
            assert!(VersionReq::parse(input).is_ok(), "rejected {input:?}");
        }
    }

    #[test]
    fn version_prefixed_wildcard_operators_match_stable_versions() {
        for input in ["~vx", "^vx", "~ vx", "^ vx", "1 ~vx"] {
            let range = r(input);
            assert!(range.matches(&v("1.0.0")), "{input}");
            if input != "1 ~vx" {
                assert!(range.matches(&v("9.0.0")), "{input}");
            }
        }
    }

    #[test]
    fn version_then_equality_prefix_matches_npm_partial_ranges() {
        for input in ["v=1", "^v=1", "~v=1", "v=x", "^v=x"] {
            let range = r(input);
            assert!(range.matches(&v("1.0.0")), "{input}");
        }
        let exact_caret = r("^v=1.2.3");
        assert!(exact_caret.matches(&v("1.2.3")));
        assert!(!exact_caret.matches(&v("2.0.0")));
    }

    #[test]
    fn equality_prefixes_preserve_npm_range_operator_meaning() {
        for input in ["^=x", "^ = x", "~=x", "~ = x", "==x", "= =x", ">= =x"] {
            let range = r(input);
            assert!(range.matches(&v("0.0.0")), "{input}");
            assert!(range.matches(&v("9.0.0")), "{input}");
        }
        for input in ["^=1.2", "^ = 1.2", "^ =1.2"] {
            let range = r(input);
            assert!(range.matches(&v("1.9.0")), "{input}");
            assert!(!range.matches(&v("2.0.0")), "{input}");
        }
        for input in ["==1", "= =1", "1 - ==2"] {
            let range = r(input);
            assert!(range.matches(&v("1.0.0")), "{input}");
            assert!(!range.matches(&v("3.0.0")), "{input}");
        }
    }

    #[test]
    fn reversed_hyphen_bounds_match_no_version() {
        for input in ["1 - 0.x", "2 - 1", "2.0.0 - 1.0.0", "1.x - 0.x"] {
            let range = r(input);
            for version in ["0.0.0", "0.9.9", "1.0.0", "1.9.9", "2.0.0", "9.0.0"] {
                assert!(!range.matches(&v(version)), "{input} matched {version}");
            }
        }
        let disjunction = r("2 - 1 || 3");
        assert!(!disjunction.matches(&v("2.0.0")));
        assert!(disjunction.matches(&v("3.0.0")));
    }

    #[test]
    fn hyphen_ranges_reject_additional_conjuncts() {
        for input in [
            "^ = 1 - 2",
            "> = 1 - 2",
            "1 - =x 3",
            ">=1 1 - 2",
            "1 - 2 <=3",
        ] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn full_stable_hyphen_bounds_reject_equality_prefixes() {
        for input in [
            "=1.2.3 - 2",
            "1 - =2.0.0",
            "=1.2.3+build - 2",
            "1 - =2.0.0+build",
            "v=1.2.3 - 2",
            "v=1.0.0-alpha - 2",
            "1 - v=2.0.0",
        ] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn hyphen_range_bounds_allow_versions_prereleases_and_wildcards() {
        for input in [
            "1 - 2",
            "1.0 - 2.5",
            "1.2.3 - 2.0.0",
            "1.x - 2.x",
            "v1.2.3 - v2.0.0",
            "1.2.3-alpha+build - 2.0.0-beta",
            "1\t-\t2",
            "1 - 2 || >=3",
            "1 - =x",
            "=x - 1",
        ] {
            assert!(!has_invalid_range_token(input), "rejected {input:?}");
        }
    }

    #[test]
    fn wildcard_comparator_conjunctions_preserve_numeric_bounds() {
        for input in ["1 =x", "1 = x", "1 =X", "1 =*", "1 >=x"] {
            let range = r(input);
            assert!(range.matches(&v("1.0.0")), "rejected lower bound: {input}");
            assert!(range.matches(&v("1.9.9")), "rejected major range: {input}");
            assert!(!range.matches(&v("2.0.0")), "lost upper bound: {input}");
        }
    }

    #[test]
    fn hyphen_range_equality_prefixes_follow_npm_bounds() {
        for input in ["1 - =x", "1\t-\t=x", "1 - =x || 3", "v=1 - 2"] {
            let range = r(input);
            assert!(!range.matches(&v("0.9.9")), "lost lower bound: {input}");
            assert!(range.matches(&v("1.0.0")), "rejected lower bound: {input}");
            if !input.ends_with(" - 2") {
                assert!(
                    range.matches(&v("9.0.0")),
                    "lost wildcard upper bound: {input}"
                );
            }
        }
        let version_prefixed_upper = r("1 - v=2");
        assert!(version_prefixed_upper.matches(&v("2.9.9")));
        assert!(!version_prefixed_upper.matches(&v("3.0.0")));
        let range = r("=x - 1");
        assert!(range.matches(&v("0.0.0")));
        assert!(range.matches(&v("1.9.9")));
        assert!(!range.matches(&v("2.0.0")));
    }

    #[test]
    fn wildcard_comparator_disjunctions_preserve_empty_and_any_ranges() {
        let any = r("^1 || =x");
        assert!(any.matches(&v("0.0.0")));
        assert!(any.matches(&v("9.0.0")));
        assert!(!any.matches(&v("1.0.0-alpha")));

        let empty = r(">=1 <x");
        assert!(!empty.matches(&v("0.0.0")));
        assert!(!empty.matches(&v("1.0.0")));
        assert!(!empty.matches(&v("9.0.0")));
    }

    #[test]
    fn empty_wildcard_comparators_absorb_only_their_conjunction() {
        for input in [">=1 <x", ">=1 < x", ">x >=1", "> x >=1"] {
            let range = r(input);
            for version in ["0.0.0", "1.0.0", "3.0.0"] {
                assert!(!range.matches(&v(version)), "{input} matched {version}");
            }
        }
        for input in [">=1 <x || 3", "3 || > x >=1"] {
            let range = r(input);
            assert!(!range.matches(&v("1.0.0")), "{input}");
            assert!(range.matches(&v("3.0.0")), "{input}");
        }
    }

    #[test]
    fn hyphen_bounds_reject_operators_other_than_equality() {
        for input in [
            ">=1 - 2",
            "1 - <=2",
            "1 - ~x",
            "^1 - 2 || 3",
            ">=x - 1",
            "1 - <=x",
        ] {
            assert!(VersionReq::parse(input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn spaced_equality_hyphen_bounds_preserve_disjunctions() {
        for input in ["1 - = x || 0", "0 || 1 - = x"] {
            let range = r(input);
            for version in ["0.0.0", "1.0.0", "9.0.0"] {
                assert!(range.matches(&v(version)), "{input} rejected {version}");
            }
        }
        let range = r("1 - = 2 || 4");
        assert!(range.matches(&v("2.9.9")));
        assert!(range.matches(&v("4.0.0")));
        assert!(!range.matches(&v("3.0.0")));
    }

    #[test]
    fn equality_hyphen_bounds_preserve_prereleases_and_metadata() {
        for input in [
            "1 - =2.0.0-beta",
            "1 - = 2.0.0-beta || 4",
            "1 - v=2.0.0-beta",
        ] {
            let range = r(input);
            assert!(range.matches(&v("2.0.0-alpha")), "{input}");
            assert!(range.matches(&v("2.0.0-beta")), "{input}");
            assert!(!range.matches(&v("2.0.0")), "{input}");
        }
        for input in ["1.0.0-alpha - =x", "1.0.0-alpha+build - = x || 3"] {
            let range = r(input);
            assert!(range.matches(&v("1.0.0-alpha")), "{input}");
            assert!(range.matches(&v("1.0.0")), "{input}");
            assert!(range.matches(&v("9.0.0")), "{input}");
        }
    }

    // --- Display ---

    #[test]
    fn display_preserves_original() {
        let range = r("^1.0.0 || ^2.0.0");
        assert_eq!(range.to_string(), "^1.0.0 || ^2.0.0");
    }

    #[test]
    fn parse_trims_surrounding_whitespace() {
        let range = VersionReq::parse("  ^1.0.0 || ^2.0.0  ").unwrap();
        assert!(range.matches(&v("1.5.0")));
        assert!(range.matches(&v("2.5.0")));
        assert_eq!(range.original(), "^1.0.0 || ^2.0.0");
    }

    // --- Serde ---

    #[test]
    fn serde_roundtrip() {
        let range = r("^1.0.0");
        let json = serde_json::to_string(&range).unwrap();
        let parsed: VersionReq = serde_json::from_str(&json).unwrap();
        assert_eq!(range.original(), parsed.original());
    }

    #[test]
    fn canonical_single_comparator_fast_path_matches_node_semver() {
        let cases = [
            "^1.2.3",
            "^0.2.3",
            "^0.0.3",
            "~1.2.3",
            "1.2.3",
            "=1.2.3",
            ">=1.2.3",
            "<=1.2.3",
            ">1.2.3",
            "<1.2.3",
            ">=1.0.0 <2.0.0",
            "^1.0.0 || ^2.0.0",
        ];
        let versions = [
            v("0.0.2"),
            v("0.0.3"),
            v("0.0.4"),
            v("0.2.3"),
            v("0.2.9"),
            v("0.3.0"),
            v("1.0.0"),
            v("1.2.2"),
            v("1.2.3"),
            v("1.2.4"),
            v("1.9.9"),
            v("2.0.0"),
            v("2.1.0"),
        ];
        for input in cases {
            let parsed = parse_node_semver_range(input).unwrap();
            let reference = node_semver::Range::parse(input).unwrap();
            for ver in &versions {
                let node_ver = ver.to_node_semver();
                assert_eq!(
                    parsed.satisfies(&node_ver),
                    reference.satisfies(&node_ver),
                    "mismatch for {input} on {ver}"
                );
            }
        }
        assert!(is_canonical_single_comparator("^1.2.3"));
        assert!(!is_canonical_single_comparator("^1.2"));
        assert!(!is_canonical_single_comparator("^1.2.x"));
        assert!(!is_canonical_single_comparator(">=1.0.0 <2.0.0"));
        assert!(!is_canonical_single_comparator("^1.2.3-alpha.1"));
        assert!(normalize_wildcard_range_operators("^1.0.0 || ^2.0.0").is_none());
    }

    #[test]
    fn compact_range_fast_path_matches_node_semver_across_operators_partials_and_prereleases() {
        let max = node_semver::MAX_SAFE_INTEGER;
        let max_caret = format!("^{max}.0.0");
        let max_gte = format!(">={max}.0.0");
        let max_lt = format!("<{max}.0.0");

        let fast_ranges = [
            "*",
            "x",
            "X",
            "1.2.3",
            "=1.2.3",
            "1.2.3-alpha.1",
            "=1.2.3-alpha.1",
            "1.2.3+build.1",
            "^1.2.3",
            "^0.2.3",
            "^0.0.3",
            "^0.0.0",
            "^1.2.3-alpha.1",
            "^0.2.3-alpha.1",
            "^0.0.3-alpha.1",
            "^0.0.0-alpha.1",
            "^1.2.3+build.9",
            "^0",
            "^0.0",
            "^0.2",
            "^1",
            "^1.2",
            "^18",
            "~1.2.3",
            "~0.2.3",
            "~0.0.3",
            "~1.2.3-alpha.1",
            "~0.0.3-alpha.1",
            "~0",
            "~0.2",
            "~1",
            "~1.2",
            "1",
            "1.2",
            "1.x",
            "1.x.x",
            "1.2.x",
            "1.2.*",
            ">=1.2.3",
            ">=1.2.3-alpha.1",
            ">=1.2",
            ">=1",
            ">1.2.3",
            ">1.2.3-alpha.1",
            ">1.2",
            ">1",
            "<=1.2.3",
            "<=1.2.3-alpha.1",
            "<=1.2",
            "<=1",
            "<1.2.3",
            "<1.2.3-alpha.1",
            "<1.2",
            "<1",
            ">=1.0.0 <2.0.0",
            ">=1.2.3-alpha.1 <2.0.0",
            ">=1.0.0 <1.2",
            "^1.0.0 || ^2.0.0",
            "^18 || ^19 || ^20",
            ">=1.2.3-alpha.1 <1.3.0 || ~2.0.0-rc.1 || 3.1.4",
            "^0.0.3-alpha.1 || <=0.2 || >18.2",
        ];

        let all_ranges: Vec<&str> = fast_ranges
            .iter()
            .copied()
            .chain([
                max_caret.as_str(),
                max_gte.as_str(),
                max_lt.as_str(),
                ">=1.0.0 <1.0.1-rc.2",
                "1.0.0 - 2.0.0",
                "v1.2.3",
                "= 1.2.3",
            ])
            .collect();

        let versions = [
            v("0.0.0-0"),
            v("0.0.0-alpha.0"),
            v("0.0.0-alpha.1"),
            v("0.0.0-alpha.2"),
            v("0.0.0"),
            v("0.0.1-0"),
            v("0.0.1"),
            v("0.0.3-0"),
            v("0.0.3-alpha.0"),
            v("0.0.3-alpha.1"),
            v("0.0.3-alpha.2"),
            v("0.0.3"),
            v("0.0.4-0"),
            v("0.0.4"),
            v("0.1.0"),
            v("0.2.0-0"),
            v("0.2.0"),
            v("0.2.3-alpha.0"),
            v("0.2.3-alpha.1"),
            v("0.2.3-beta.0"),
            v("0.2.3"),
            v("0.2.9"),
            v("0.3.0-0"),
            v("0.3.0"),
            v("1.0.0-0"),
            v("1.0.0-alpha.1"),
            v("1.0.0"),
            v("1.0.1-0"),
            v("1.0.1-rc.1"),
            v("1.0.1-rc.2"),
            v("1.0.1"),
            v("1.1.9"),
            v("1.2.0-0"),
            v("1.2.0"),
            v("1.2.2"),
            v("1.2.3-0"),
            v("1.2.3-alpha.0"),
            v("1.2.3-alpha.1"),
            v("1.2.3-alpha.1+build.7"),
            v("1.2.3-alpha.2"),
            v("1.2.3-beta.0"),
            v("1.2.3"),
            v("1.2.3+sha.deadbeef"),
            v("1.2.4-alpha.1"),
            v("1.2.4"),
            v("1.3.0-0"),
            v("1.3.0"),
            v("1.9.9"),
            v("2.0.0-0"),
            v("2.0.0-rc.1"),
            v("2.0.0-rc.2"),
            v("2.0.0"),
            v("2.1.0"),
            v("3.1.4"),
            v("18.0.0-rc.1"),
            v("18.0.0"),
            v("18.2.9"),
            v("18.3.0"),
            v("19.0.0"),
            v("20.5.0"),
            v("21.0.0"),
            v(&format!("{max}.0.0")),
        ];

        for input in fast_ranges {
            let compact = CompactRange::parse(input).unwrap();
            assert!(
                !matches!(compact.matcher, RangeMatcher::Fallback(_)),
                "expected fast path for {input:?}, got Fallback"
            );
        }

        for input in all_ranges {
            let compact = CompactRange::parse(input).unwrap();
            let reference = parse_node_semver_range(input).unwrap();
            for ver in &versions {
                let node_ver = ver.to_node_semver();
                assert_eq!(
                    compact.matches(ver),
                    reference.satisfies(&node_ver),
                    "satisfies mismatch for range {input:?} on version {ver}"
                );
            }
            assert_eq!(
                compact.min_version().map(|ver| ver.to_node_semver()),
                reference.min_version(),
                "min_version mismatch for range {input:?}"
            );
        }
    }

    #[test]
    fn compact_range_rejects_control_and_unicode_whitespace_and_handles_edge_cases() {
        // Control & Unicode whitespace rejected identically to parse_node_semver_range.
        for bad in [
            ">=1.0.0\n<2.0.0",
            ">=1.0.0\r\n<2.0.0",
            ">=1.0.0\u{00a0}<2.0.0",
            "^1.0.0\n||^2.0.0",
            "1.0.0\u{00a0}|| 2.0.0",
            "1.2.3\u{2028}||\u{2028}2.0.0",
            ">=1.0.0\x0b<2.0.0",
            ">=1.0.0\x0c<2.0.0",
        ] {
            assert_eq!(
                CompactRange::parse(bad).is_ok(),
                parse_node_semver_range(bad).is_ok(),
                "accept/reject mismatch for {bad:?}"
            );
            assert!(
                CompactRange::parse(bad).is_err(),
                "expected Err for {bad:?}"
            );
        }

        // Spaced operators & inclusive upper bounds stay on the fast path.
        for fast in [
            ">= 1.0.0 < 2.0.0",
            ">=1.0.0 <=2.0.0",
            ">1.0.0 <2.0.0",
            ">1.0.0 <=2.0.0",
            "^ 1.2.3",
            "~ 1.2.3",
            "* || >2 || >=1.2.3-alpha",
            "* || >=1.2.3-alpha <2",
        ] {
            let compact = CompactRange::parse(fast).unwrap();
            assert!(
                !matches!(compact.matcher, RangeMatcher::Fallback(_)),
                "expected fast path for {fast:?}"
            );
        }

        // Wildcard disjunction with prerelease branch agrees across fast path, wrapper, and VersionReq::eq.
        let wild_pre_fast = VersionReq::parse("* || >2 || >=1.2.3-alpha").unwrap();
        let wild_pre_spaced = VersionReq::parse("* || > 2 || >= 1.2.3-alpha").unwrap();
        let plain_star = VersionReq::parse("*").unwrap();
        let beta = Version::parse("1.2.3-beta").unwrap();
        assert!(wild_pre_fast.matches(&beta));
        assert!(wild_pre_spaced.matches(&beta));
        assert!(!plain_star.matches(&beta));
        assert_ne!(wild_pre_fast, plain_star);
        assert_eq!(wild_pre_fast, wild_pre_spaced);

        // `>1.2.3-<long-pre>` near MAX_LENGTH and `>1.2.MAX_SAFE_INTEGER || 2.0.0` min_version.
        let long_pre = format!(">1.2.3-{}", "a".repeat(248));
        let long_range = CompactRange::parse(&long_pre).unwrap();
        let long_min = long_range
            .min_version()
            .expect("min_version near MAX_LENGTH");
        assert!(long_range.matches(&long_min));

        let max_patch_or = format!(">1.2.{} || 2.0.0", node_semver::MAX_SAFE_INTEGER);
        let max_range = CompactRange::parse(&max_patch_or).unwrap();
        let max_min = max_range
            .min_version()
            .expect("min_version at MAX_SAFE_INTEGER");
        let v130 = Version::parse("1.3.0").unwrap();
        assert!(max_range.matches(&v130));
        assert!(v130 >= max_min);

        // Build metadata stripped on `^`/`~` lower bounds.
        assert_eq!(
            CompactRange::parse("^1.2.3+build.9")
                .unwrap()
                .min_version()
                .unwrap()
                .to_string(),
            "1.2.3"
        );
        assert_eq!(
            CompactRange::parse("~1.2.3+build.9")
                .unwrap()
                .min_version()
                .unwrap()
                .to_string(),
            "1.2.3"
        );
    }

    #[test]
    fn compact_range_seeded_differential_fuzz_matches_wrapper() {
        let versions: Vec<Version> = [
            "0.0.0-0",
            "0.0.0-alpha.1",
            "0.0.0",
            "0.0.1-0",
            "0.0.1",
            "0.1.0-alpha.1",
            "0.1.0",
            "0.2.0",
            "1.0.0-0",
            "1.0.0-alpha.1",
            "1.0.0-beta.0",
            "1.0.0",
            "1.0.1",
            "1.2.0",
            "1.2.3-0",
            "1.2.3-alpha.1",
            "1.2.3-alpha.2",
            "1.2.3-beta.0",
            "1.2.3",
            "1.2.3+build.1",
            "1.2.4-alpha.1",
            "1.2.4",
            "1.3.0",
            "2.0.0-0",
            "2.0.0-rc.1",
            "2.0.0",
            "2.1.0",
            "3.0.0",
        ]
        .into_iter()
        .map(|s| Version::parse(s).unwrap())
        .collect();
        let node_versions: Vec<node_semver::Version> =
            versions.iter().map(Version::to_node_semver).collect();

        let ops = [
            "", "=", "^", "~", ">", ">=", "<", "<=", ">= ", "< ", "^ ", "~ ",
        ];
        let vals = [
            "*",
            "x",
            "0",
            "1",
            "2",
            "0.0",
            "0.1",
            "1.2",
            "1.x",
            "1.2.x",
            "0.0.0",
            "0.0.0-0",
            "0.0.1",
            "1.0.0",
            "1.0.0-alpha.1",
            "1.2.3",
            "1.2.3-alpha.1",
            "1.2.3+b",
            "1.2.4",
            "2.0.0",
            "2.0.0-rc.1",
        ];
        let seps = [" ", "\t", " || ", "||", " - ", "\n", "\u{00a0}"];

        let mut state: u64 = 0x517cc1b727220a95;
        let mut next = || -> usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };

        for _ in 0..4000 {
            let parts = 1 + (next() % 3);
            let mut range_str = String::new();
            for i in 0..parts {
                if i > 0 {
                    range_str.push_str(seps[next() % seps.len()]);
                }
                range_str.push_str(ops[next() % ops.len()]);
                range_str.push_str(vals[next() % vals.len()]);
            }
            let compact = CompactRange::parse(&range_str);
            let reference = parse_node_semver_range(&range_str);
            assert_eq!(
                compact.is_ok(),
                reference.is_ok(),
                "accept/reject mismatch for {range_str:?}: compact={compact:?}, ref={reference:?}"
            );
            if let (Ok(c), Ok(r)) = (compact, reference) {
                let min_v = c.min_version();
                for (v, nv) in versions.iter().zip(&node_versions) {
                    let cm = c.matches(v);
                    let rm = r.satisfies(nv);
                    assert_eq!(
                        cm, rm,
                        "satisfies mismatch for {range_str:?} on {v}: compact={cm}, ref={rm}"
                    );
                    if cm && let Some(min) = &min_v {
                        assert!(
                            v >= min,
                            "min_version {min} exceeded satisfying version {v} for {range_str:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn narrow_descending_by_matches_full_scan_across_prereleases_and_disjunctions() {
        let mut versions: Vec<Version> = [
            "0.0.1",
            "0.0.2-alpha.1",
            "0.0.2",
            "0.1.0",
            "0.2.0",
            "1.0.0-alpha.1",
            "1.0.0-beta.2",
            "1.0.0",
            "1.2.3-rc.1",
            "1.2.3",
            "1.2.4",
            "1.9.0",
            "2.0.0-rc.1",
            "2.0.0",
            "2.1.0",
            "3.0.0",
        ]
        .into_iter()
        .map(|s| Version::parse(s).unwrap())
        .collect();
        versions.sort_by(|a, b| b.cmp(a));

        for spec in [
            "*",
            "1.2.3",
            "=1.0.0-alpha.1",
            "^0.0.2-alpha.1",
            "^1.0.0-alpha.1",
            "^1.2.3",
            "~1.2.3",
            ">=1.0.0 <2.0.0",
            ">=1.0.0-alpha.1 <=1.2.3",
            ">1.0.0 <=2.0.0",
            "<2.0.0",
            "<=1.2.3-rc.1",
            ">1.2.3",
            ">=2.0.0-rc.1",
            "1.x",
            "1.2.x",
            "^0.1.0 || ^2.0.0",
            "1.0.0-alpha.1 || >=2.1.0",
            "1.0.0 - 2.0.0",
        ] {
            let range = CompactRange::parse(spec).unwrap();
            let expected: Vec<&Version> = versions.iter().filter(|v| range.matches(v)).collect();
            let narrowed: Vec<&Version> = range
                .narrow_descending_by(&versions, |v| v)
                .iter()
                .filter(|v| range.matches(v))
                .collect();
            assert_eq!(
                narrowed, expected,
                "narrow_descending_by dropped or reordered matches for {spec:?}"
            );
        }
    }

    #[test]
    fn subset_and_disjoint_cover_common_semver_ranges_and_fail_closed_on_fallback() {
        let parse = |s: &str| CompactRange::parse(s).unwrap();

        assert!(parse("^1.0.0").is_subset_of(&parse("^1.0.0")));
        assert!(parse("^1.2.0").is_subset_of(&parse("^1.0.0")));
        assert!(parse("~1.2.0").is_subset_of(&parse("^1.0.0")));
        assert!(parse("1.2.3").is_subset_of(&parse("^1.0.0")));
        assert!(parse("^1.0.0").is_subset_of(&parse("*")));
        assert!(parse("^1.0.0 || ^2.0.0").is_subset_of(&parse(">=1.0.0 <3.0.0")));
        assert!(parse(">=1.0.0 <3.0.0").is_subset_of(&parse("^1.0.0 || ^2.0.0")));

        assert!(!parse("^1.0.0").is_subset_of(&parse("^9.0.0")));
        assert!(!parse("^1.0.0").is_subset_of(&parse("^1.2.0")));
        assert!(!parse("^1.0.0").is_subset_of(&parse(">=1.5.0")));
        assert!(!parse("*").is_subset_of(&parse("^1.0.0")));
        assert!(!parse("^1.0.0-alpha.1").is_subset_of(&parse("^1.0.0")));
        assert!(parse("^1.0.0-alpha.2").is_subset_of(&parse("^1.0.0-alpha.1")));
        assert!(parse("1.0.0-alpha.2").is_subset_of(&parse("^1.0.0-alpha.1")));

        assert!(parse("^1.0.0").is_disjoint_from(&parse("^2.0.0")));
        assert!(parse("^1.0.0").is_disjoint_from(&parse("^9.0.0")));
        assert!(parse("<1.0.0").is_disjoint_from(&parse(">=1.0.0")));
        assert!(parse("1.0.0-alpha.1").is_disjoint_from(&parse("^1.0.0")));
        assert!(!parse("^1.0.0").is_disjoint_from(&parse("^1.2.0")));
        assert!(!parse("^1.0.0").is_disjoint_from(&parse(">=1.5.0")));
        assert!(!parse("^1.0.0").is_disjoint_from(&parse("*")));

        // Hyphen ranges hit the fallback path and must fail closed.
        let fallback = parse("1.0.0 - 2.0.0");
        assert!(fallback.is_fallback());
        assert!(!parse("^1.0.0").is_subset_of(&fallback));
        assert!(!fallback.is_subset_of(&parse("*")));
        assert!(!parse("^9.0.0").is_disjoint_from(&fallback));
    }
}
