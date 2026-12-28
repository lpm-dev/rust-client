//! Cover grammars for destructuring: an expression that covers an assignment target or a
//! binding pattern.

use oxc_allocator::{ArenaBox, ArenaVec, Dummy, GetAllocator};
use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};

use super::cover::{Cover, CoverCheck, CoverElement};
use crate::{ParserConfig as Config, ParserImpl, diagnostics};

#[inline]
fn unassign_gap<C: Config>(p: &mut ParserImpl<'_, C>, start: u32, end: u32) {
    if start < end {
        p.unassign_comments_keeping_annotations(Span::new(start, end));
    }
}

pub trait CoverGrammar<'a, T, C: Config>: Sized {
    fn cover(value: T, p: &mut ParserImpl<'a, C>) -> Self;
}

impl<'a, C: Config> CoverGrammar<'a, Expression<'a>, C> for AssignmentTarget<'a> {
    fn cover(expr: Expression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        // Cover conversion reads no token, so it checks the stack floor
        // itself. Nested targets pass through here once per level.
        if p.below_stack_floor() {
            return p.stopped_at_stack_floor();
        }
        match expr {
            Expression::ArrayExpression(array_expr) => {
                let pat = ArrayAssignmentTarget::cover(array_expr.unbox(), p);
                AssignmentTarget::ArrayAssignmentTarget(p.alloc(pat))
            }
            Expression::ObjectExpression(object_expr) => {
                let pat = ObjectAssignmentTarget::cover(object_expr.unbox(), p);
                AssignmentTarget::ObjectAssignmentTarget(p.alloc(pat))
            }
            _ => AssignmentTarget::from(SimpleAssignmentTarget::cover(expr, p)),
        }
    }
}

impl<'a, C: Config> CoverGrammar<'a, Expression<'a>, C> for SimpleAssignmentTarget<'a> {
    fn cover(expr: Expression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        // Nested parentheses recurse here without passing through `AssignmentTarget::cover`.
        if p.below_stack_floor() {
            return p.stopped_at_stack_floor();
        }
        match expr {
            Expression::Identifier(ident) => {
                SimpleAssignmentTarget::AssignmentTargetIdentifier(ident)
            }
            match_member_expression!(Expression) => {
                let member_expr = expr.into_member_expression();
                SimpleAssignmentTarget::from(member_expr)
            }
            Expression::ParenthesizedExpression(expr) => {
                let span = expr.span;
                match expr.unbox().expression {
                    Expression::ObjectExpression(_) | Expression::ArrayExpression(_) => {
                        p.fatal_error(diagnostics::invalid_assignment(span))
                    }
                    expr => {
                        let inner_span = expr.span();
                        unassign_gap(p, span.start, inner_span.start);
                        unassign_gap(p, inner_span.end, span.end);
                        SimpleAssignmentTarget::cover(expr, p)
                    }
                }
            }
            Expression::TSAsExpression(expr) => match expr.expression.get_inner_expression() {
                Expression::Identifier(_)
                | Expression::StaticMemberExpression(_)
                | Expression::ComputedMemberExpression(_)
                | Expression::PrivateFieldExpression(_) => {
                    SimpleAssignmentTarget::TSAsExpression(expr)
                }
                _ => p.fatal_error(diagnostics::invalid_assignment(expr.span())),
            },
            Expression::TSSatisfiesExpression(expr) => {
                match expr.expression.get_inner_expression() {
                    Expression::Identifier(_)
                    | Expression::StaticMemberExpression(_)
                    | Expression::ComputedMemberExpression(_)
                    | Expression::PrivateFieldExpression(_) => {
                        SimpleAssignmentTarget::TSSatisfiesExpression(expr)
                    }
                    _ => p.fatal_error(diagnostics::invalid_assignment(expr.span())),
                }
            }
            Expression::TSNonNullExpression(expr) => match expr.expression.get_inner_expression() {
                Expression::Identifier(_)
                | Expression::StaticMemberExpression(_)
                | Expression::ComputedMemberExpression(_)
                | Expression::PrivateFieldExpression(_) => {
                    SimpleAssignmentTarget::TSNonNullExpression(expr)
                }
                _ => p.fatal_error(diagnostics::invalid_assignment(expr.span())),
            },
            Expression::TSTypeAssertion(expr) => match expr.expression.get_inner_expression() {
                Expression::Identifier(_)
                | Expression::StaticMemberExpression(_)
                | Expression::ComputedMemberExpression(_)
                | Expression::PrivateFieldExpression(_) => {
                    SimpleAssignmentTarget::TSTypeAssertion(expr)
                }
                _ => p.fatal_error(diagnostics::invalid_assignment(expr.span())),
            },
            Expression::TSInstantiationExpression(expr) => {
                p.fatal_error(diagnostics::invalid_lhs_assignment(expr.span()))
            }
            expr => p.fatal_error(diagnostics::invalid_assignment(expr.span())),
        }
    }
}

impl<'a, C: Config> CoverGrammar<'a, ArrayExpression<'a>, C> for ArrayAssignmentTarget<'a> {
    // Destructuring-target conversion is comparatively rare and large. Keeping it out of line
    // stops it being inlined into `AssignmentTarget::cover`, whose common arm (simple targets)
    // would otherwise carry this body's large stack frame + callee-saved spills on every call.
    #[inline(never)]
    fn cover(expr: ArrayExpression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        let array_span = expr.span;
        p.unassign_parenthesized_target_comments(array_span);
        let len = expr.elements.len();
        // A final spread becomes `rest`, so it needs no slot in `elements`.
        let capacity = len
            - usize::from(matches!(
                expr.elements.last(),
                Some(ArrayExpressionElement::SpreadElement(_))
            ));
        let mut elements = ArenaVec::with_capacity_in(capacity, p);
        let mut rest = None;
        let mut cursor = array_span.start;

        for (i, elem) in expr.elements.into_iter().enumerate() {
            let elem_span = elem.span();
            unassign_gap(p, cursor, elem_span.start);
            match elem {
                match_expression!(ArrayExpressionElement) => {
                    let expr = elem.into_expression();
                    let target = AssignmentTargetMaybeDefault::cover(expr, p);
                    elements.push(ArrayAssignmentTargetElement::from(target));
                }
                ArrayExpressionElement::SpreadElement(elem) => {
                    if i == len - 1 {
                        let span = elem.span;
                        let argument = elem.unbox().argument;
                        let arg_span = argument.span();
                        unassign_gap(p, span.start, arg_span.start);
                        if !matches!(
                            argument.get_inner_expression(),
                            Expression::Identifier(_)
                                | Expression::ArrayExpression(_)
                                | Expression::ObjectExpression(_)
                                | Expression::StaticMemberExpression(_)
                                | Expression::ComputedMemberExpression(_)
                                | Expression::PrivateFieldExpression(_)
                        ) {
                            p.error(diagnostics::invalid_rest_assignment_target(argument.span()));
                        }
                        let target = match p.parenthesized_target_error_span(&argument) {
                            Some(span) => p.fatal_error(diagnostics::invalid_assignment(span)),
                            None => AssignmentTarget::cover(argument, p),
                        };
                        unassign_gap(p, arg_span.end, span.end);
                        rest = Some(AssignmentTargetRest::boxed(span, target, p));
                        if let Some(span) = p.state.trailing_commas.remove(&array_span.start) {
                            p.error(diagnostics::rest_element_trailing_comma(span));
                        }
                    } else {
                        let error = diagnostics::spread_last_element(elem.span);
                        return p.fatal_error(error);
                    }
                }
                ArrayExpressionElement::Elision(elision) => {
                    elements.push(ArrayAssignmentTargetElement::Elision(elision));
                }
            }
            cursor = cursor.max(elem_span.end);
        }
        unassign_gap(p, cursor, array_span.end);

        ArrayAssignmentTarget::new(array_span, elements, rest, p)
    }
}

impl<'a, C: Config> CoverGrammar<'a, Expression<'a>, C> for AssignmentTargetMaybeDefault<'a> {
    fn cover(expr: Expression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        if let Some(span) = p.parenthesized_target_error_span(&expr) {
            return p.fatal_error(diagnostics::invalid_assignment(span));
        }
        match expr {
            Expression::AssignmentExpression(assignment_expr) => {
                if assignment_expr.operator != AssignmentOperator::Assign {
                    p.error(diagnostics::invalid_assignment_target_default_value_operator(
                        assignment_expr.span,
                    ));
                }
                let target = AssignmentTargetWithDefault::cover(assignment_expr.unbox(), p);
                AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(p.alloc(target))
            }
            expr => {
                let target = AssignmentTarget::cover(expr, p);
                AssignmentTargetMaybeDefault::from(target)
            }
        }
    }
}

impl<'a, C: Config> CoverGrammar<'a, AssignmentExpression<'a>, C>
    for AssignmentTargetWithDefault<'a>
{
    fn cover(expr: AssignmentExpression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        let left_span = expr.left.span();
        let right_span = expr.right.span();
        unassign_gap(p, expr.span.start, left_span.start);
        unassign_gap(p, left_span.end, right_span.start);
        unassign_gap(p, right_span.end, expr.span.end);
        AssignmentTargetWithDefault::new(expr.span, expr.left, expr.right, p)
    }
}

impl<'a, C: Config> CoverGrammar<'a, ObjectExpression<'a>, C> for ObjectAssignmentTarget<'a> {
    // Kept out of line for the same reason as `ArrayAssignmentTarget::cover` above: avoid
    // inlining this large body into the hot `AssignmentTarget::cover` dispatcher.
    #[inline(never)]
    fn cover(expr: ObjectExpression<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        let object_span = expr.span;
        p.unassign_parenthesized_target_comments(object_span);
        let len = expr.properties.len();
        // A final spread becomes `rest`, so it needs no slot in `properties`.
        let capacity = len
            - usize::from(matches!(
                expr.properties.last(),
                Some(ObjectPropertyKind::SpreadProperty(_))
            ));
        let mut properties = ArenaVec::with_capacity_in(capacity, p);
        let mut rest = None;
        let mut cursor = object_span.start;

        for (i, elem) in expr.properties.into_iter().enumerate() {
            let elem_span = elem.span();
            unassign_gap(p, cursor, elem_span.start);
            match elem {
                ObjectPropertyKind::ObjectProperty(property) => {
                    let target = AssignmentTargetProperty::cover(property.unbox(), p);
                    properties.push(target);
                }
                ObjectPropertyKind::MethodProperty(property) => {
                    let target =
                        p.fatal_error(diagnostics::invalid_assignment(property.value.span));
                    properties.push(target);
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    if i == len - 1 {
                        let span = spread.span;
                        let argument = spread.unbox().argument;
                        let arg_span = argument.span();
                        unassign_gap(p, span.start, arg_span.start);
                        if !matches!(
                            argument.get_inner_expression(),
                            Expression::Identifier(_)
                                | Expression::StaticMemberExpression(_)
                                | Expression::ComputedMemberExpression(_)
                                | Expression::PrivateFieldExpression(_)
                        ) {
                            p.error(diagnostics::invalid_rest_assignment_target(argument.span()));
                        }
                        if let Some(span) = p.state.trailing_commas.remove(&object_span.start) {
                            p.error(diagnostics::rest_element_trailing_comma(span));
                        }
                        let target = match p.parenthesized_target_error_span(&argument) {
                            Some(span) => p.fatal_error(diagnostics::invalid_assignment(span)),
                            None => AssignmentTarget::cover(argument, p),
                        };
                        unassign_gap(p, arg_span.end, span.end);
                        rest = Some(AssignmentTargetRest::boxed(span, target, p));
                    } else {
                        return p.fatal_error(diagnostics::spread_last_element(spread.span));
                    }
                }
            }
            cursor = cursor.max(elem_span.end);
        }
        unassign_gap(p, cursor, object_span.end);

        ObjectAssignmentTarget::new(object_span, properties, rest, p)
    }
}

impl<'a, C: Config> CoverGrammar<'a, ObjectProperty<'a>, C> for AssignmentTargetProperty<'a> {
    fn cover(property: ObjectProperty<'a>, p: &mut ParserImpl<'a, C>) -> Self {
        let prop_span = property.span;
        if property.shorthand {
            let binding = match property.value {
                Expression::Identifier(ident) => ident.unbox(),
                _ => return p.unexpected(),
            };
            // convert `CoverInitializedName`
            let init = p
                .state
                .cover_initialized_name
                .remove(&prop_span.start)
                .map(|cover| cover.initializer);
            unassign_gap(p, prop_span.start, binding.span.start);
            if let Some(ref init) = init {
                let init_span = init.span();
                unassign_gap(p, binding.span.end, init_span.start);
                unassign_gap(p, init_span.end, prop_span.end);
            } else {
                unassign_gap(p, binding.span.end, prop_span.end);
            }
            AssignmentTargetProperty::new_assignment_target_property_identifier(
                prop_span, binding, init, p,
            )
        } else {
            let key_span = property.key.span();
            let value_span = property.value.span();
            unassign_gap(p, prop_span.start, key_span.start);
            unassign_gap(p, key_span.end, value_span.start);
            unassign_gap(p, value_span.end, prop_span.end);
            let binding = AssignmentTargetMaybeDefault::cover(property.value, p);
            AssignmentTargetProperty::new_assignment_target_property_property(
                prop_span,
                property.key,
                binding,
                p,
            )
        }
    }
}

impl<'a, C: Config> ParserImpl<'a, C> {
    /// The span to report if `expr` is in `ParserState::parenthesized_targets`.
    fn parenthesized_target_error_span(&self, expr: &Expression<'a>) -> Option<Span> {
        let targets = &self.state.parenthesized_targets;
        if targets.is_empty() {
            return None;
        }
        let start = expr.span().start;
        let index = targets.binary_search_by_key(&start, |&(start, _)| start).ok()?;
        Some(targets[index].1)
    }

    // `ObjectLiteral`, `ArrayLiteral` and `IdentifierReference` cover the matching binding
    // patterns. A conversion must only be given an expression that passed its check.

    /// Whether the elements of an undecided cover list can all be parameters.
    pub(super) fn is_cover_parameter_list(&self, cover: Cover) -> bool {
        let elements = &self.state.cover_elements[cover.base..];
        elements.iter().enumerate().all(|(index, element)| match element {
            CoverElement::Identifier { .. } | CoverElement::IdentifierWithInitializer { .. } => {
                true
            }
            CoverElement::LiteralWithInitializer { literal, .. } => {
                self.check_cover_binding(literal).is_ok()
            }
            // `(this): T => …` is reported as an arrow function with a `this` parameter.
            CoverElement::Expression(Expression::ThisExpression(_)) => self.is_ts && index == 0,
            CoverElement::Expression(expression) => {
                self.check_cover_binding_element(expression).is_ok()
            }
            CoverElement::Spread(spread) => {
                index == elements.len() - 1
                    && self.check_cover_binding_element(&spread.argument).is_ok()
            }
        })
    }

    /// Check that `expression` covers a `BindingElement`: a binding pattern that may have
    /// an initializer.
    pub(super) fn check_cover_binding_element(
        &self,
        expression: &Expression<'a>,
    ) -> CoverCheck<'a> {
        match expression {
            Expression::AssignmentExpression(assignment)
                if assignment.operator == AssignmentOperator::Assign
                    && !self.is_cover_parenthesized(assignment.span.start) =>
            {
                self.check_cover_binding_target(&assignment.left)
            }
            _ => self.check_cover_binding(expression),
        }
    }

    /// Check that `expression` covers a `BindingIdentifier` or a `BindingPattern`.
    pub(super) fn check_cover_binding(&self, expression: &Expression<'a>) -> CoverCheck<'a> {
        // The checks and conversions of binding patterns read no token, so they
        // check the stack floor themselves. Nested elements pass through here,
        // or through `check_cover_binding_target`, once per level.
        if self.below_stack_floor() {
            return Err(self.stack_floor_error(expression.span()));
        }
        match expression {
            Expression::Identifier(ident) if !self.is_cover_parenthesized(ident.span.start) => {
                Ok(())
            }
            // `(yield) => …` in a generator. `yield` is not a valid `BindingIdentifier` there,
            // but that error is more useful than one about a `YieldExpression`.
            Expression::YieldExpression(expression)
                if expression.argument.is_none()
                    && !expression.delegate
                    && !self.is_cover_parenthesized(expression.span.start) =>
            {
                Ok(())
            }
            Expression::ObjectExpression(object)
                if !self.is_cover_parenthesized(object.span.start) =>
            {
                let last = object.properties.len().wrapping_sub(1);
                for (index, property) in object.properties.iter().enumerate() {
                    match property {
                        ObjectPropertyKind::ObjectProperty(property) => {
                            if !property.shorthand {
                                self.check_cover_binding_element(&property.value)?;
                            }
                        }
                        ObjectPropertyKind::MethodProperty(property) => {
                            // Methods and accessors are not properties of a pattern.
                            return Err(diagnostics::invalid_arrow_function_parameter(
                                property.span,
                            ));
                        }
                        ObjectPropertyKind::SpreadProperty(spread) => {
                            if index != last {
                                return Err(diagnostics::binding_rest_element_last(spread.span));
                            }
                            if !matches!(
                                &spread.argument,
                                Expression::Identifier(ident)
                                    if !self.is_cover_parenthesized(ident.span.start)
                            ) {
                                return Err(diagnostics::invalid_binding_rest_element(
                                    spread.argument.span(),
                                ));
                            }
                        }
                    }
                }
                Ok(())
            }
            Expression::ArrayExpression(array)
                if !self.is_cover_parenthesized(array.span.start) =>
            {
                let last = array.elements.len().wrapping_sub(1);
                for (index, element) in array.elements.iter().enumerate() {
                    match element {
                        ArrayExpressionElement::Elision(_) => {}
                        ArrayExpressionElement::SpreadElement(spread) => {
                            if index != last {
                                return Err(diagnostics::binding_rest_element_last(spread.span));
                            }
                            self.check_cover_binding_element(&spread.argument)?;
                        }
                        element => self.check_cover_binding_element(element.to_expression())?,
                    }
                }
                Ok(())
            }
            _ => Err(diagnostics::invalid_arrow_function_parameter(expression.span())),
        }
    }

    /// Check that an assignment target, which an expression was already refined to, covers
    /// a `BindingIdentifier` or a `BindingPattern`.
    fn check_cover_binding_target(&self, target: &AssignmentTarget<'a>) -> CoverCheck<'a> {
        if self.below_stack_floor() {
            return Err(self.stack_floor_error(target.span()));
        }
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(ident)
                if !self.is_cover_parenthesized(ident.span.start) =>
            {
                Ok(())
            }
            AssignmentTarget::ObjectAssignmentTarget(object)
                if !self.is_cover_parenthesized(object.span.start) =>
            {
                for property in &object.properties {
                    if let AssignmentTargetProperty::AssignmentTargetPropertyProperty(property) =
                        property
                    {
                        self.check_cover_binding_target_maybe_default(&property.binding)?;
                    }
                }
                match &object.rest {
                    Some(rest)
                        if !matches!(
                            &rest.target,
                            AssignmentTarget::AssignmentTargetIdentifier(ident)
                                if !self.is_cover_parenthesized(ident.span.start)
                        ) =>
                    {
                        Err(diagnostics::invalid_binding_rest_element(rest.target.span()))
                    }
                    _ => Ok(()),
                }
            }
            AssignmentTarget::ArrayAssignmentTarget(array)
                if !self.is_cover_parenthesized(array.span.start) =>
            {
                for element in array
                    .elements
                    .iter()
                    .filter_map(ArrayAssignmentTargetElement::as_assignment_target_maybe_default)
                {
                    self.check_cover_binding_target_maybe_default(element)?;
                }
                match &array.rest {
                    Some(rest) => self.check_cover_binding_target(&rest.target),
                    None => Ok(()),
                }
            }
            _ => Err(diagnostics::invalid_arrow_function_parameter(target.span())),
        }
    }

    fn check_cover_binding_target_maybe_default(
        &self,
        target: &AssignmentTargetMaybeDefault<'a>,
    ) -> CoverCheck<'a> {
        match target {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(target) => {
                self.check_cover_binding_target(&target.binding)
            }
            _ => self.check_cover_binding_target(target.to_assignment_target()),
        }
    }

    /// Convert an expression that covers a `BindingElement`.
    pub(super) fn cover_expression_to_binding_element(
        &mut self,
        expression: Expression<'a>,
    ) -> BindingPattern<'a> {
        match expression {
            Expression::AssignmentExpression(assignment) => {
                let AssignmentExpression { span, left, right, .. } = assignment.unbox();
                let left_span = left.span();
                let right_span = right.span();
                unassign_gap(self, span.start, left_span.start);
                unassign_gap(self, left_span.end, right_span.start);
                unassign_gap(self, right_span.end, span.end);
                let left = self.cover_assignment_target_to_binding_pattern(left);
                BindingPattern::new_assignment_pattern(span, left, right, self)
            }
            expression => self.cover_expression_to_binding_pattern(expression),
        }
    }

    /// Convert an expression that covers a `BindingIdentifier` or a `BindingPattern`.
    pub(super) fn cover_expression_to_binding_pattern(
        &mut self,
        expression: Expression<'a>,
    ) -> BindingPattern<'a> {
        if self.below_stack_floor() {
            return self.stopped_at_stack_floor();
        }
        match expression {
            Expression::Identifier(ident) => {
                BindingPattern::new_binding_identifier(ident.span, ident.name, self)
            }
            Expression::YieldExpression(expression) => {
                let span = expression.span;
                self.error(diagnostics::identifier_generator("yield", span, false));
                // Copy `"yield"` into arena. All non-empty strings in AST must be in arena
                // or source text. Don't slice source text as `yield` keyword may contain escapes.
                let name = self.ident(self.allocator().alloc_str("yield"));
                BindingPattern::new_binding_identifier(span, name, self)
            }
            Expression::ObjectExpression(object) => {
                let ObjectExpression { span, properties, .. } = object.unbox();
                self.unassign_parenthesized_target_comments(span);
                let has_rest =
                    matches!(properties.last(), Some(ObjectPropertyKind::SpreadProperty(_)));
                let mut list =
                    ArenaVec::with_capacity_in(properties.len() - usize::from(has_rest), self);
                let mut rest = None;
                let mut cursor = span.start;
                for property in properties {
                    let elem_span = property.span();
                    unassign_gap(self, cursor, elem_span.start);
                    match property {
                        ObjectPropertyKind::ObjectProperty(property) => {
                            let ObjectProperty { span: prop_span, key, value, shorthand, .. } =
                                property.unbox();
                            let value = if shorthand {
                                // `{ a }`, or the `CoverInitializedName` `{ a = b }`.
                                let val_span = value.span();
                                let binding = self.cover_expression_to_binding_pattern(value);
                                let cover = if self.state.cover_initialized_name.is_empty() {
                                    None
                                } else {
                                    self.state.cover_initialized_name.remove(&prop_span.start)
                                };
                                unassign_gap(self, prop_span.start, val_span.start);
                                if let Some(cover) = cover {
                                    let init_span = cover.initializer.span();
                                    unassign_gap(self, val_span.end, init_span.start);
                                    unassign_gap(self, init_span.end, prop_span.end);
                                    BindingPattern::new_assignment_pattern(
                                        prop_span,
                                        binding,
                                        cover.initializer,
                                        self,
                                    )
                                } else {
                                    unassign_gap(self, val_span.end, prop_span.end);
                                    binding
                                }
                            } else {
                                let key_span = key.span();
                                let val_span = value.span();
                                unassign_gap(self, prop_span.start, key_span.start);
                                unassign_gap(self, key_span.end, val_span.start);
                                unassign_gap(self, val_span.end, prop_span.end);
                                self.cover_expression_to_binding_element(value)
                            };
                            list.push(BindingProperty::new(prop_span, key, value, shorthand, self));
                        }
                        // The check rejects methods and accessors.
                        ObjectPropertyKind::MethodProperty(_) => {}
                        ObjectPropertyKind::SpreadProperty(spread) => {
                            rest = Some(self.cover_spread_to_binding_rest(spread, span.start));
                        }
                    }
                    cursor = cursor.max(elem_span.end);
                }
                unassign_gap(self, cursor, span.end);
                BindingPattern::new_object_pattern(span, list, rest, self)
            }
            Expression::ArrayExpression(array) => {
                let ArrayExpression { span, elements, .. } = array.unbox();
                self.unassign_parenthesized_target_comments(span);
                let has_rest =
                    matches!(elements.last(), Some(ArrayExpressionElement::SpreadElement(_)));
                let mut list =
                    ArenaVec::with_capacity_in(elements.len() - usize::from(has_rest), self);
                let mut rest = None;
                let mut cursor = span.start;
                for element in elements {
                    let elem_span = element.span();
                    unassign_gap(self, cursor, elem_span.start);
                    match element {
                        ArrayExpressionElement::Elision(elision) => {
                            list.push(ArrayPatternElement::Elision(elision));
                        }
                        ArrayExpressionElement::SpreadElement(spread) => {
                            rest = Some(self.cover_spread_to_binding_rest(spread, span.start));
                        }
                        element => {
                            let element = element.into_expression();
                            let element = self.cover_expression_to_binding_element(element);
                            list.push(ArrayPatternElement::from(element));
                        }
                    }
                    cursor = cursor.max(elem_span.end);
                }
                unassign_gap(self, cursor, span.end);
                BindingPattern::new_array_pattern(span, list, rest, self)
            }
            // The check rejects every other expression.
            _ => Dummy::dummy(self.allocator()),
        }
    }

    /// Convert the spread element that ends an object or array literal starting at
    /// `literal_start` to the rest element of a pattern.
    fn cover_spread_to_binding_rest(
        &mut self,
        spread: ArenaBox<'a, SpreadElement<'a>>,
        literal_start: u32,
    ) -> ArenaBox<'a, BindingRestElement<'a>> {
        let SpreadElement { span, argument, .. } = spread.unbox();
        let arg_span = argument.span();
        unassign_gap(self, span.start, arg_span.start);
        unassign_gap(self, arg_span.end, span.end);
        let argument = self.cover_expression_to_binding_element(argument);
        if let BindingPattern::AssignmentPattern(pattern) = &argument {
            self.error(diagnostics::a_rest_element_cannot_have_an_initializer(pattern.span));
        }
        if !self.state.trailing_commas.is_empty()
            && let Some(comma_span) = self.state.trailing_commas.remove(&literal_start)
            && !self.ctx.has_ambient()
        {
            self.error(diagnostics::rest_element_trailing_comma(comma_span));
        }
        BindingRestElement::boxed(span, argument, self)
    }

    /// Convert an assignment target that covers a `BindingIdentifier` or a `BindingPattern`.
    pub(super) fn cover_assignment_target_to_binding_pattern(
        &mut self,
        target: AssignmentTarget<'a>,
    ) -> BindingPattern<'a> {
        if self.below_stack_floor() {
            return self.stopped_at_stack_floor();
        }
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(ident) => {
                BindingPattern::new_binding_identifier(ident.span, ident.name, self)
            }
            AssignmentTarget::ObjectAssignmentTarget(object) => {
                let ObjectAssignmentTarget { span, properties, rest, .. } = object.unbox();
                let mut list = ArenaVec::with_capacity_in(properties.len(), self);
                for property in properties {
                    list.push(match property {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(property) => {
                            let AssignmentTargetPropertyIdentifier { span, binding, init, .. } =
                                property.unbox();
                            let key = PropertyKey::StaticIdentifier(IdentifierName::boxed(
                                binding.span,
                                binding.name,
                                self,
                            ));
                            let value = BindingPattern::new_binding_identifier(
                                binding.span,
                                binding.name,
                                self,
                            );
                            let value = match init {
                                Some(init) => {
                                    BindingPattern::new_assignment_pattern(span, value, init, self)
                                }
                                None => value,
                            };
                            BindingProperty::new(span, key, value, true, self)
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(property) => {
                            let AssignmentTargetPropertyProperty { span, name, binding, .. } =
                                property.unbox();
                            let value = self
                                .cover_assignment_target_maybe_default_to_binding_element(binding);
                            BindingProperty::new(span, name, value, false, self)
                        }
                    });
                }
                let rest = rest.map(|rest| self.cover_assignment_target_rest_to_binding_rest(rest));
                BindingPattern::new_object_pattern(span, list, rest, self)
            }
            AssignmentTarget::ArrayAssignmentTarget(array) => {
                let ArrayAssignmentTarget { span, elements, rest, .. } = array.unbox();
                let mut list = ArenaVec::with_capacity_in(elements.len(), self);
                for element in elements {
                    list.push(match element {
                        ArrayAssignmentTargetElement::Elision(elision) => {
                            ArrayPatternElement::Elision(elision)
                        }
                        element => ArrayPatternElement::from(
                            self.cover_assignment_target_maybe_default_to_binding_element(
                                element.into_assignment_target_maybe_default(),
                            ),
                        ),
                    });
                }
                let rest = rest.map(|rest| self.cover_assignment_target_rest_to_binding_rest(rest));
                BindingPattern::new_array_pattern(span, list, rest, self)
            }
            // The check rejects every other target.
            _ => Dummy::dummy(self.allocator()),
        }
    }

    fn cover_assignment_target_maybe_default_to_binding_element(
        &mut self,
        target: AssignmentTargetMaybeDefault<'a>,
    ) -> BindingPattern<'a> {
        match target {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(target) => {
                let AssignmentTargetWithDefault { span, binding, init, .. } = target.unbox();
                let left = self.cover_assignment_target_to_binding_pattern(binding);
                BindingPattern::new_assignment_pattern(span, left, init, self)
            }
            target => {
                self.cover_assignment_target_to_binding_pattern(target.into_assignment_target())
            }
        }
    }

    fn cover_assignment_target_rest_to_binding_rest(
        &mut self,
        rest: ArenaBox<'a, AssignmentTargetRest<'a>>,
    ) -> ArenaBox<'a, BindingRestElement<'a>> {
        let AssignmentTargetRest { span, target, .. } = rest.unbox();
        let argument = self.cover_assignment_target_to_binding_pattern(target);
        BindingRestElement::boxed(span, argument, self)
    }
}
