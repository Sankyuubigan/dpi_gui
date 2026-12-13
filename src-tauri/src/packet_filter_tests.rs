use super::direct_source_port_predicate;

#[test]
fn scoped_rendering_keeps_protocol_direction_and_port_conditions() {
    let scope = direct_source_port_predicate(38100, 38355);
    let mut atoms = scope.atom_names_for_test();
    atoms.sort();
    let mut expected = [
        "outbound",
        "tcp.SrcPort >= 38100", "tcp.SrcPort <= 38355",
        "udp.SrcPort >= 38100", "udp.SrcPort <= 38355",
        "inbound", "tcp", "tcp.Syn", "tcp.Fin", "tcp.Rst",
        "tcp.DstPort >= 38100", "tcp.DstPort <= 38355",
    ];
    expected.sort_unstable();
    assert_eq!(atoms, expected);
}

#[test]
fn capture_exclusion_negates_only_atomic_tests() {
    let filter = direct_source_port_predicate(38100, 38355).render_negated();
    assert!(!filter.contains("not ("), "{filter}");
    assert!(!filter.contains("!("), "{filter}");
    // НЕ инвертируем операторы: irrelevant UDP/TCP-поле не обязано уметь < или >.
    assert!(filter.contains("not tcp.SrcPort >= 38100 or not tcp.SrcPort <= 38355"));
    assert!(filter.contains("not udp.SrcPort >= 38100 or not udp.SrcPort <= 38355"));
    assert!(filter.contains("not tcp.Syn and not tcp.Fin and not tcp.Rst"));
    assert!(filter.contains("not tcp.DstPort >= 38100 or not tcp.DstPort <= 38355"));
}

#[test]
fn capture_exclusion_is_boolean_negation_for_every_atom_assignment_including_irrelevant_fields() {
    let scope = direct_source_port_predicate(38100, 38355);
    let atoms = scope.atom_names_for_test();
    assert_eq!(atoms.len(), 12, "все независимые условия scoped-предиката учтены");
    // Атомы независимы: отсутствующее у другого протокола поле тоже проверяется false,
    // а не молча заменяется выводом из противоположного сравнения.
    for assignment in 0..(1_usize << atoms.len()) {
        let value = |name: &str| {
            let index = atoms.iter().position(|atom| atom == name).expect("атом из того же дерева");
            assignment & (1_usize << index) != 0
        };
        assert_eq!(
            scope.evaluate_for_test(true, &value),
            !scope.evaluate_for_test(false, &value),
            "assignment={assignment:#x}, atoms={atoms:?}",
        );
    }
}
