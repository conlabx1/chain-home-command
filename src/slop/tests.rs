use super::*;
use crate::test_support::TempDir;

#[test]
fn detects_slop_and_defender_uses_word_boundaries() {
    let temp = TempDir::new();
    let bad_assert = concat!("assert", "!(true);");
    let bad_eq = concat!("assert_eq!", "(foo(1, 2), foo(1, 2), \"msg\");");
    let bad_marker = concat!("// ", "TO", "DO: later");
    let bad_comment = concat!("// ", "return x\nreturn x;");
    let src_a = format!(
        "pub fn wrap_used(x: u8) -> u8 {{ inner(x) }}\n\
         pub fn wrap(x: u8) -> u8 {{ inner(x) }}\n\
         {bad_marker}\n\
         {bad_comment}\n\
         fn inner(x: u8) -> u8 {{ x }}\n\
         fn t() {{ {bad_assert} {bad_eq} }}\n"
    );
    fs::write(temp.0.join("a.rs"), src_a).unwrap();
    fs::write(
        temp.0.join("main.rs"),
        "fn main() { let _ = wrap_used(1); }\n",
    )
    .unwrap();

    let report = scan_repo(&temp.0, 50, 8);
    assert!(report.report_only);
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.kind == "tautological_test")
            .count(),
        1
    );
    assert!(count_tautological_assertions(bad_eq) == 1);
    let used = report
        .findings
        .iter()
        .find(|f| f.symbol.as_deref() == Some("wrap_used"))
        .unwrap();
    assert_eq!(used.defender_verdict, DefenderVerdict::ProtectedByReference);
    // "wrap" must NOT match substring inside "wrap_used".
    let unused = report
        .findings
        .iter()
        .find(|f| f.symbol.as_deref() == Some("wrap"))
        .unwrap();
    assert_eq!(unused.defender_verdict, DefenderVerdict::SafeToReview);
}

#[test]
fn detects_three_way_duplicated_blocks() {
    let temp = TempDir::new();
    let block = (0..8)
        .map(|i| format!("let v{i} = compute_step_{i}(input);"))
        .collect::<Vec<_>>()
        .join("\n");
    let prefix = "// lead comment\n\n// second comment\n\nfn f1() {\n";
    fs::write(temp.0.join("one.rs"), format!("{prefix}{block}\n}}\n")).unwrap();
    fs::write(temp.0.join("two.rs"), format!("{prefix}{block}\n}}\n")).unwrap();
    fs::write(temp.0.join("three.rs"), format!("{prefix}{block}\n}}\n")).unwrap();

    let report = scan_repo(&temp.0, 50, 8);
    let dup = report
        .findings
        .iter()
        .find(|f| f.kind == "duplicated_block")
        .unwrap();
    assert_eq!(dup.line, 5);
}

#[test]
fn detects_implicit_state_machines_and_skips_small_or_test_structs() {
    let temp = TempDir::new();
    fs::write(
        temp.0.join("state.rs"),
        "#[cfg(test)]\n\
         mod early_tests;\n\
         pub struct AfterCfgTest {\n\
         pub running: bool,\n\
         pub(crate) paused: bool,\n\
         // ignored: bool,\n\
         failed: bool,\n\
         done: bool,\n\
         }\n\
         pub struct InlineFlags { a: bool, b: bool, c: bool, d: bool }\n\
         struct SmallOk {\n\
         a: bool,\n\
         b: bool,\n\
         c: bool,\n\
         }\n\
         #[cfg(test)]\n\
         mod tests {\n\
         struct FixtureFlags { a: bool, b: bool, c: bool, d: bool }\n\
         struct TestMulti {\n\
         a: bool,\n\
         b: bool,\n\
         c: bool,\n\
         d: bool,\n\
         }\n\
         }\n",
    )
    .unwrap();
    fs::write(
        temp.0.join("ui.ts"),
        "export class ModalState {\n\
         public open: boolean;\n\
         private readonly busy: boolean;\n\
         protected dirty?: boolean;\n\
         // skipped: boolean;\n\
         static readonly confirmed: boolean;\n\
         }\n",
    )
    .unwrap();
    fs::write(
        temp.0.join("py_cls.py"),
        "class Worker:\n\
         \"\"\"\n\
         flag1: bool\n\
         flag2: bool\n\
         flag3: bool\n\
         flag4: bool\n\
         \"\"\"\n\
         active: bool\n\
         paused: bool\n\
         def run(self):\n\
             tmp1: bool = True\n\
             tmp2: bool = False\n\
             tmp3: bool = True\n\
             tmp4: bool = False\n",
    )
    .unwrap();

    let report = scan_repo(&temp.0, 50, 8);
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == "implicit_state_machine")
        .collect();
    let names: BTreeSet<_> = hits.iter().filter_map(|f| f.symbol.as_deref()).collect();
    assert_eq!(
        names,
        BTreeSet::from(["AfterCfgTest", "InlineFlags", "ModalState"])
    );
}
