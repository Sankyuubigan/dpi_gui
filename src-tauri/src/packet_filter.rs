//! Scoped direct-port предикат для winws и исключения его пакетов из NETWORK capture.
//!
//! У дерева нет узла Not: отрицание спускается только до атомарных TEST.
//! Поэтому на выходе не может появиться недопустимый WinDivert `not (A or B)`.

pub(crate) struct PacketPredicate {
    root: Expression,
}

pub(crate) enum Expression {
    Test(String),
    All(Vec<Expression>),
    Any(Vec<Expression>),
}

impl Expression {
    fn render(&self, negated: bool, is_root: bool) -> String {
        match self {
            Self::Test(test) if negated => format!("not {}", test),
            Self::Test(test) => test.clone(),
            Self::All(parts) | Self::Any(parts) => {
                let separator = match (self, negated) {
                    (Self::All(_), false) | (Self::Any(_), true) => " and ",
                    _ => " or ",
                };
                let body = parts
                    .iter()
                    .map(|part| part.render(negated, false))
                    .collect::<Vec<_>>()
                    .join(separator);
                if is_root { body } else { format!("({})", body) }
            }
        }
    }

    #[cfg(test)]
    fn evaluate(&self, negated: bool, test: &impl Fn(&str) -> bool) -> bool {
        match self {
            Self::Test(atom) => test(atom) != negated,
            Self::All(parts) | Self::Any(parts) => {
                let conjunction = matches!((self, negated), (Self::All(_), false) | (Self::Any(_), true));
                let mut answer = conjunction;
                for part in parts {
                    let value = part.evaluate(negated, test);
                    answer = if conjunction { answer && value } else { answer || value };
                }
                answer
            }
        }
    }

    #[cfg(test)]
    fn atom_names(&self, names: &mut Vec<String>) {
        match self {
            Self::Test(atom) => names.push(atom.clone()),
            Self::All(parts) | Self::Any(parts) => {
                for part in parts {
                    part.atom_names(names);
                }
            }
        }
    }
}

impl PacketPredicate {
    pub(crate) fn from_expression(root: Expression) -> Self {
        Self { root }
    }

    pub(crate) fn render(&self) -> String {
        self.root.render(false, true)
    }

    pub(crate) fn render_negated(&self) -> String {
        self.root.render(true, true)
    }

    #[cfg(test)]
    pub(crate) fn atom_names_for_test(&self) -> Vec<String> {
        let mut names = Vec::new();
        self.root.atom_names(&mut names);
        names
    }

    #[cfg(test)]
    pub(crate) fn evaluate_for_test(&self, negated: bool, test: &impl Fn(&str) -> bool) -> bool {
        self.root.evaluate(negated, test)
    }
}

fn test(text: impl Into<String>) -> Expression {
    Expression::Test(text.into())
}

pub(crate) fn test_expr(text: impl Into<String>) -> Expression {
    test(text)
}

pub(crate) fn all_expr(parts: Vec<Expression>) -> Expression { all(parts) }

pub(crate) fn any_expr(parts: Vec<Expression>) -> Expression { any(parts) }

fn all(parts: Vec<Expression>) -> Expression { Expression::All(parts) }
fn any(parts: Vec<Expression>) -> Expression { Expression::Any(parts) }

fn in_range(field: &str, start: u16, end: u16) -> Expression {
    all(vec![
        test(format!("{} >= {}", field, start)),
        test(format!("{} <= {}", field, end)),
    ])
}

/// Прежний scoped-фильтр: outbound source TCP/UDP и inbound SYN/FIN/RST TCP.
pub(crate) fn direct_source_port_predicate(start: u16, end: u16) -> PacketPredicate {
    let outbound = all(vec![
        test("outbound"),
        any(vec![
            in_range("tcp.SrcPort", start, end),
            in_range("udp.SrcPort", start, end),
        ]),
    ]);
    let inbound = all(vec![
        test("inbound"),
        test("tcp"),
        any(vec![test("tcp.Syn"), test("tcp.Fin"), test("tcp.Rst")]),
        in_range("tcp.DstPort", start, end),
    ]);
    PacketPredicate { root: any(vec![outbound, inbound]) }
}

/// Протокол-группированное исключение диапазона source-портов для outbound-only
/// capture (10-ответ Q5). `render_negated()` от `direct_source_port_predicate`
/// НЕЛЬЗЯ использовать для исключения: поле чужого протокола под `not` в
/// WinDivert ложно, поэтому `(not tcp.SrcPort >= S ...) and (not udp.SrcPort
/// >= S ...)` режет ВЕСЬ outbound (живой инцидент 14.12: 39112 inbound, 0
/// outbound). Здесь каждое сравнение живёт внутри своей протокольной группы,
/// поэтому чужое поле никогда не оценивается.
pub(crate) fn capture_source_port_exclusion_predicate(start: u16, end: u16) -> PacketPredicate {
    let src_outside_range = |proto: &str| {
        any(vec![
            test(format!("{proto}.SrcPort < {start}")),
            test(format!("{proto}.SrcPort > {end}")),
        ])
    };
    let root = any(vec![
        all(vec![test("tcp"), src_outside_range("tcp")]),
        all(vec![test("udp"), src_outside_range("udp")]),
    ]);
    PacketPredicate { root }
}

#[cfg(test)]
#[path = "packet_filter_tests.rs"]
mod tests;
