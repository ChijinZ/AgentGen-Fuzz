use super::{InstrumentedFunction, InstrumentedJump};
use serde::{Deserialize, Serialize};

/// Conservative source classification. Raw LLVM polarity alone never justifies
/// reducing a target's value; legacy artifacts retain full functional weight.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchValue {
    #[default]
    Functional,
    DefensiveArgument,
    EarlyReturn,
    AllocationFailure,
}

impl BranchValue {
    pub fn weight(self) -> f64 {
        f64::from(self.weight_percent()) / 100.0
    }

    pub(super) fn weight_percent(self) -> u8 {
        match self {
            Self::Functional => 100,
            Self::DefensiveArgument => 30,
            Self::EarlyReturn => 20,
            Self::AllocationFailure => 5,
        }
    }
}

fn balanced_end(text: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    for (i, ch) in text.char_indices() {
        if ch == open {
            depth += 1;
        }
        if ch == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i + ch.len_utf8());
            }
        }
        // Ambiguous C syntax (strings, comments, macros): retain full weight.
        if matches!(ch, '"' | '\'' | '#' | '/') {
            return None;
        }
    }
    None
}

fn statement(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.starts_with('{') {
        let end = balanced_end(text, '{', '}')?;
        Some((&text[1..end - 1], &text[end..]))
    } else {
        let end = text.find(';')? + 1;
        Some((&text[..end], &text[end..]))
    }
}

fn error_return(body: &str) -> bool {
    let body = body.trim();
    let Some(expr) = body
        .strip_prefix("return")
        .and_then(|s| s.strip_suffix(';'))
    else {
        return false;
    };
    matches!(expr.trim(), "" | "0" | "-1" | "NULL" | "nullptr" | "false")
        || regex::Regex::new(r"^(?:[A-Z_]+_)?(?:ERROR|ERR|FAILURE|INVALID)(?:_[A-Z_]+)?$")
            .unwrap()
            .is_match(expr.trim())
}

pub(super) fn classify_branch_value(
    jump: &InstrumentedJump,
    raw_direction: i64,
    function: &InstrumentedFunction,
    source: &str,
) -> BranchValue {
    let Some(polarity) = jump.source_true_direction else {
        return BranchValue::Functional;
    };
    if !matches!(raw_direction, 0 | 1) {
        return BranchValue::Functional;
    }
    let missing_true = if raw_direction == 1 {
        polarity
    } else {
        !polarity
    };
    let line = jump.line.saturating_sub(1) as usize;
    let lines: Vec<_> = source.lines().collect();
    let Some(first) = lines.get(line) else {
        return BranchValue::Functional;
    };
    let text = first.trim_start();
    if first.match_indices("if").count() != 1 {
        return BranchValue::Functional;
    }
    let Some(rest) = text
        .strip_prefix("if")
        .map(str::trim_start)
        .filter(|s| s.starts_with('('))
    else {
        return BranchValue::Functional;
    };
    // Do not classify another predicate on the same line or a compound condition.
    let joined = std::iter::once(rest)
        .chain(lines.iter().skip(line + 1).copied())
        .collect::<Vec<_>>()
        .join("\n");
    let Some(end) = balanced_end(&joined, '(', ')') else {
        return BranchValue::Functional;
    };
    let condition = joined[1..end - 1].trim();
    if condition.contains("&&") || condition.contains("||") || condition.contains('(') {
        return BranchValue::Functional;
    }
    let Some((yes, tail)) = statement(&joined[end..]) else {
        return BranchValue::Functional;
    };
    let body = if missing_true {
        yes
    } else {
        let Some(other) = tail.trim_start().strip_prefix("else") else {
            return BranchValue::Functional;
        };
        let Some((no, _)) = statement(other) else {
            return BranchValue::Functional;
        };
        no
    }
    .trim();
    let failed = error_return(body);
    let failure_goto = body
        .strip_prefix("goto ")
        .and_then(|s| s.strip_suffix(';'))
        .filter(|label| matches!(label.trim(), "fail" | "failure" | "error" | "oom"))
        .is_some_and(|label| {
            let label = format!("{}:", label.trim());
            let end = function.end_line.min(lines.len() as u64) as usize;
            lines.get(line..end).is_some_and(|lines| {
                let rest = lines.join("\n");
                rest.split_once(&label).is_some_and(|(_, cleanup)| {
                    cleanup.split_inclusive(';').any(|part| {
                        part.rfind("return")
                            .is_some_and(|i| error_return(&part[i..]))
                    })
                })
            })
        });
    if !failed && !failure_goto {
        return BranchValue::Functional;
    }
    let compact: String = condition.chars().filter(|c| !c.is_whitespace()).collect();
    let null_var = compact
        .strip_prefix('!')
        .or_else(|| compact.strip_suffix("==NULL"))
        .or_else(|| compact.strip_suffix("==nullptr"));
    if missing_true {
        if let Some(var) = null_var
            .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            let start = function.start_line.saturating_sub(1) as usize;
            if let Some(prefix) = lines.get(start..line) {
                let assignment = format!(
                    r"\b{}\s*=\s*(?:\([^;=]*\)\s*)?(?:malloc|calloc|realloc|strdup)\s*\(",
                    regex::escape(var)
                );
                if regex::Regex::new(&assignment)
                    .unwrap()
                    .is_match(&prefix.join("\n"))
                {
                    return BranchValue::AllocationFailure;
                }
            }
            if function.parameters.iter().any(|p| {
                p.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|token| token == var)
            }) {
                return BranchValue::DefensiveArgument;
            }
        }
    }
    if missing_true && failed {
        for parameter in &function.parameters {
            let name = parameter
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|token| !token.is_empty())
                .last()
                .unwrap_or("");
            if !name.is_empty() && [format!("{name}<0"), format!("{name}<=0")].contains(&compact) {
                return BranchValue::DefensiveArgument;
            }
        }
    }
    if failed && (body != "return 0;" || function.return_type.contains('*')) {
        BranchValue::EarlyReturn
    } else {
        BranchValue::Functional
    }
}
