use crate::expr::{All, Expr, SequenceExpr, SpelledNumberExpr};
use crate::linting::expr_linter::Chunk;
use crate::linting::{ExprLinter, LintKind, Suggestion};
use crate::patterns::{NominalPhrase, WordSet};
use crate::token_string_ext::TokenStringExt;
use crate::{CharStringExt, Lint, Token, TokenKind};

pub struct QuantifierNumeralConflict {
    expr: All,
}

impl Default for QuantifierNumeralConflict {
    fn default() -> Self {
        Self {
            expr: All::new(vec![
                Box::new(
                    SequenceExpr::default()
                        .then_quantifier()
                        .t_ws()
                        .then_longest_of([
                            Box::new(SpelledNumberExpr) as Box<dyn Expr>,
                            Box::new(SequenceExpr::default().then_cardinal_number()),
                        ]),
                ),
                Box::new(SequenceExpr::unless(SequenceExpr::any_of([
                    Box::new(WordSet::new(["all", "any", "every", "no"])) as Box<dyn Expr>,
                    Box::new(SequenceExpr::word_set(["each", "some"]).t_ws().t_aco("one")),
                ]))),
            ]),
        }
    }
}

impl ExprLinter for QuantifierNumeralConflict {
    type Unit = Chunk;

    fn expr(&self) -> &dyn Expr {
        &self.expr
    }

    fn match_to_lint_with_context(
        &self,
        toks: &[Token],
        src: &[char],
        ctx: Option<(&[Token], &[Token])>,
    ) -> Option<Lint> {
        // If there's a hyphen straight after the number it's probably part of a compound
        if let Some((_, [next_tok, ..])) = ctx
            && next_tok.kind.is_hyphen()
        {
            return None;
        }

        let qtok = toks.first().unwrap();
        let quant = qtok.get_str(src);

        // Handle special cases for "least", "most", "each", and "both"
        match quant.to_ascii_lowercase().as_str() {
            "least" | "most" => {
                if let Some((previous, _)) = ctx
                    && let [.., prev_word, prev_space] = previous
                    && prev_space.kind.is_whitespace()
                    && prev_word.kind.is_word()
                    && prev_word.get_ch(src).eq_ch(&['a', 't'])
                {
                    return None;
                }
            }

            "each" => {
                return Some(Lint {
                    span: qtok.span,
                    lint_kind: LintKind::Usage,
                    suggestions: vec![Suggestion::replace_with_match_case(
                        "every".chars().collect(),
                        qtok.get_ch(src),
                    )],
                    message: "Use 'every' instead of 'each' before a number.".to_owned(),
                    ..Default::default()
                });
            }

            "both" => {
                if let Some((_, following)) = ctx
                    && let Some(noun_phrase_span) = NominalPhrase.run(1, following, src)
                    && let [ws, conj, ..] = following.get(noun_phrase_span.end..).unwrap_or(&[])
                    && ws.kind.is_whitespace()
                    && conj.kind.is_conjunction()
                    && conj.get_str(src).eq_ignore_ascii_case("and")
                {
                    return None;
                }

                // "both" names a set of exactly two, so a following numeral cannot be the count.
                // In "both 1979 entries" the year labels the noun instead. Only "both" is treated
                // this way: after a vague quantifier a four-digit numeral may well be the count,
                // as in "several 1500 units".
                //
                // "both 1500 units" is genuinely ambiguous, and a numeral in the year range is
                // read as a year there too, so that phrasing is no longer flagged. Narrowing the
                // range only moves the boundary; telling the two apart needs more than the number.
                if let [.., number_tok] = toks
                    && is_year(number_tok, src)
                    && let Some((_, following)) = ctx
                    && NominalPhrase.run(1, following, src).is_some()
                {
                    return None;
                }
            }

            _ => {} // Continue with the default case
        }

        Some(Lint {
            span: toks.span()?,
            lint_kind: LintKind::Grammar,
            suggestions: vec![],
            message: format!("The word '{quant}' should not be used before a number."),
            ..Default::default()
        })
    }

    fn description(&self) -> &'static str {
        "Detects quantifier-numeral conflicts."
    }
}

/// Whether the token is a four-digit numeral that can be read as a calendar year.
fn is_year(token: &Token, src: &[char]) -> bool {
    let TokenKind::Number(number) = token.kind else {
        return false;
    };

    // Only a bare, plainly written four-digit numeral: "1979", not "1,979", "1979th" or "0x7BB".
    number.suffix.is_none()
        && number.radix == 10
        && token.span.len() == 4
        && token.get_ch(src).iter().all(char::is_ascii_digit)
        && number.value.fract() == 0.0
        && (1500.0..=2099.0).contains(&number.value.into_inner())
}

#[cfg(test)]
mod tests {
    use crate::linting::tests::{assert_lint_count, assert_no_lints, assert_suggestion_result};

    use super::QuantifierNumeralConflict;

    #[test]
    fn flag_several_two() {
        assert_lint_count(
            "A few minutes ago, there was an outage due to several two hosts being down at the same time.",
            QuantifierNumeralConflict::default(),
            1,
        );
    }

    #[test]
    fn dont_flag_at_least() {
        assert_no_lints(
            "Serving a company that encourages the \"996\" work schedule usually means working for at least 60 hours per week.",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn dont_flag_at_most() {
        assert_no_lints(
            "But don't worry, the second machine takes at most 3 years.",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn dont_flag_both_32_bit_and_64_bit() {
        assert_no_lints(
            "Both 32 bit and 64 bit architectures are supported.",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn dont_flag_more_1_click() {
        assert_no_lints(
            "For more 1-click cloud deployments, see [Cloud Deployment",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn correct_each_2() {
        assert_suggestion_result(
            "OSSEC by default run rootkit check each 2 hours.",
            QuantifierNumeralConflict::default(),
            "OSSEC by default run rootkit check every 2 hours.",
        );
    }

    #[test]
    fn ignore_no_two_adjacent_characters_2486() {
        assert_no_lints(
            "No two adjacent characters are the same.",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn dont_flag_both_1979_entries_5216() {
        assert_no_lints(
            "If you choose both 1979 entries, you get a discount.",
            QuantifierNumeralConflict::default(),
        );
    }

    #[test]
    fn still_flag_non_year_number_before_a_noun() {
        assert_lint_count(
            "There were several 12 hosts down.",
            QuantifierNumeralConflict::default(),
            1,
        );
    }

    #[test]
    fn still_flag_year_with_no_following_noun() {
        assert_lint_count(
            "There were several 1979.",
            QuantifierNumeralConflict::default(),
            1,
        );
    }

    #[test]
    fn dont_flag_both_2003_releases() {
        assert_no_lints(
            "He kept both 2003 releases on vinyl.",
            QuantifierNumeralConflict::default(),
        );
    }

    /// A four-digit numeral after a vague quantifier can still be the count, so it must keep
    /// being flagged. Only "both" fixes the count at two.
    #[test]
    fn still_flag_four_digit_count_after_vague_quantifier() {
        for text in [
            "We shipped several 1500 units last quarter.",
            "There were several 2000 attendees.",
            "Several 1024 blocks were allocated.",
        ] {
            assert_lint_count(text, QuantifierNumeralConflict::default(), 1);
        }
    }

    #[test]
    fn still_flag_both_before_a_plain_count() {
        assert_lint_count(
            "He took both 12 entries.",
            QuantifierNumeralConflict::default(),
            1,
        );
    }

    /// A four-digit numeral outside the year range is still a count after "both".
    #[test]
    fn still_flag_both_before_a_four_digit_count_outside_the_year_range() {
        for text in [
            "She read both 1200 pages.",
            "Both 2500 samples were discarded.",
        ] {
            assert_lint_count(text, QuantifierNumeralConflict::default(), 1);
        }
    }
}
