//! Pure suite-state rules from T8, T9, E12 and E14, checked through the public
//! interface and against planted faults.
//!
//! Each test states what a pass shows and which planted fault it refuses. No
//! test reads the filesystem, starts a process, uses the environment or touches
//! any I/O; every case is a deterministic value in and a value out.
use atlas_kernel::check_suite::*;

fn facts(
    tests_exist: bool,
    buildable: bool,
    active_passes: u32,
    unrepaired_red_tests: bool,
) -> SuiteFacts {
    SuiteFacts {
        tests_exist,
        buildable,
        active_passes,
        unrepaired_red_tests,
    }
}

/// T9 row 1. Pass shows: a project with no tests has no older behavior
/// protected, says so plainly, is not missing a suite, and can still become
/// Ready through the examples. Planted fault: no tests treated as protected,
/// the notice hidden, or the project reported as unable to become Ready.
#[test]
fn no_tests_warns_and_leaves_ready_possible() {
    let summary = summarize(&facts(false, true, 0, false));
    assert_eq!(summary.state, SuiteState::NoTests);
    assert!(!summary.older_behavior_protected);
    assert!(summary.no_older_behavior_protected_notice);
    assert!(!summary.suite_missing);
    assert!(!summary.at_best_unverified);
    assert!(summary.ready_possible);
    assert!(!summary.red_tests_block_ready);
}

/// T9. Pass shows: when no tests exist, NoTests wins even if the build is
/// reported broken or active passes are claimed; there is still no suite to be
/// missing and Ready remains possible through the examples. Planted fault:
/// reporting BrokenSuite or ActivePasses when no tests exist.
#[test]
fn no_tests_dominates_missing_build_and_claimed_passes() {
    for case in [facts(false, false, 0, false), facts(false, false, 7, false)] {
        let summary = summarize(&case);
        assert_eq!(summary.state, SuiteState::NoTests);
        assert!(!summary.older_behavior_protected);
        assert!(summary.no_older_behavior_protected_notice);
        assert!(!summary.suite_missing);
        assert!(summary.ready_possible);
    }
}

/// T8. Pass shows: a broken suite is missing and at best unverified, never
/// Ready, and no older behavior is protected. Planted fault: a broken suite
/// reported as protected, notice hidden, or Ready possible.
#[test]
fn broken_suite_is_missing_and_never_ready() {
    let summary = summarize(&facts(true, false, 3, false));
    assert_eq!(summary.state, SuiteState::BrokenSuite);
    assert!(!summary.older_behavior_protected);
    assert!(summary.no_older_behavior_protected_notice);
    assert!(summary.suite_missing);
    assert!(summary.at_best_unverified);
    assert!(!summary.ready_possible);
    assert!(!summary.red_tests_block_ready);
}

/// T9. Pass shows: an unbuildable suite outranks zero active passes, so the
/// state is BrokenSuite rather than TestsWithoutActivePass. Planted fault: the
/// zero-pass state chosen for a suite that cannot be built.
#[test]
fn broken_suite_outranks_zero_active_passes() {
    let summary = summarize(&facts(true, false, 0, false));
    assert_eq!(summary.state, SuiteState::BrokenSuite);
    assert!(summary.suite_missing);
    assert!(summary.at_best_unverified);
    assert!(!summary.ready_possible);
}

/// T9. Pass shows: tests that build but have no active pass leave older
/// behavior unprotected, say so, are missing and at best unverified, and cannot
/// be Ready. Planted fault: tests without an active pass reported as Ready, or
/// the no-older-behavior notice hidden.
#[test]
fn tests_without_active_pass_are_missing_and_never_ready() {
    let summary = summarize(&facts(true, true, 0, false));
    assert_eq!(summary.state, SuiteState::TestsWithoutActivePass);
    assert!(!summary.older_behavior_protected);
    assert!(summary.no_older_behavior_protected_notice);
    assert!(summary.suite_missing);
    assert!(summary.at_best_unverified);
    assert!(!summary.ready_possible);
    assert!(!summary.red_tests_block_ready);
}

/// T9. Pass shows: at least one active pass on a buildable suite with tests
/// protects older behavior, needs no warning notice, has no missing suite and
/// can become Ready. Planted fault: older behavior not protected, an extra
/// no-older-behavior notice, or Ready withheld.
#[test]
fn active_passes_protect_older_behavior_and_allow_ready() {
    for passes in [1, 9] {
        let summary = summarize(&facts(true, true, passes, false));
        assert_eq!(summary.state, SuiteState::ActivePasses);
        assert!(summary.older_behavior_protected);
        assert!(!summary.no_older_behavior_protected_notice);
        assert!(!summary.suite_missing);
        assert!(!summary.at_best_unverified);
        assert!(summary.ready_possible);
        assert!(!summary.red_tests_block_ready);
    }
}

/// T4 and T8. Pass shows: unrepaired red tests block Ready in every state,
/// make the suite missing and at best unverified, while leaving the protection
/// and notice derived from the state. Planted fault: unrepaired red tests still
/// allowing Ready or hiding whether a suite is missing.
#[test]
fn unrepaired_red_tests_block_ready_in_every_state() {
    let cases = [
        (
            facts(false, true, 0, true),
            SuiteState::NoTests,
            false,
            true,
        ),
        (
            facts(true, false, 0, true),
            SuiteState::BrokenSuite,
            false,
            true,
        ),
        (
            facts(true, true, 0, true),
            SuiteState::TestsWithoutActivePass,
            false,
            true,
        ),
        (
            facts(true, true, 2, true),
            SuiteState::ActivePasses,
            true,
            false,
        ),
    ];
    for (case, state, protected, notice) in cases {
        let summary = summarize(&case);
        assert_eq!(summary.state, state);
        assert_eq!(summary.older_behavior_protected, protected);
        assert_eq!(summary.no_older_behavior_protected_notice, notice);
        assert!(summary.suite_missing);
        assert!(summary.at_best_unverified);
        assert!(!summary.ready_possible);
        assert!(summary.red_tests_block_ready);
    }
}

/// T9 and E12. Pass shows: a declared project test command runs example tests
/// and counts as the suite, and it wins even when the project has no tests.
/// Planted fault: an Atlas-program choice replacing a declared command, or a
/// declared command refusing to run example tests.
#[test]
fn declared_command_runs_examples_and_counts_as_suite() {
    for has_tests in [false, true] {
        let choice = test_command(true, has_tests);
        assert_eq!(choice, TestCommandChoice::Declared);
        assert!(choice.runs_example_tests());
        assert!(choice.counts_as_suite());
        assert!(!choice.is_atlas_choice());
    }
}

/// E12 and T9. Pass shows: with no declared command and no tests, the language
/// program is Atlas's choice, runs example tests, and never turns the project
/// into one with a suite. Planted fault: AtlasProgram counted as a suite or
/// not marked as Atlas's choice.
#[test]
fn atlas_program_runs_examples_but_never_counts_as_suite() {
    let choice = test_command(false, false);
    assert_eq!(choice, TestCommandChoice::AtlasProgram);
    assert!(choice.runs_example_tests());
    assert!(!choice.counts_as_suite());
    assert!(choice.is_atlas_choice());
}

/// E12 and T9. Pass shows: with no declared command but existing tests, there
/// is no known command, so example tests cannot be run and added tests have no
/// result. Planted fault: Missing claiming it runs example tests, counts as a
/// suite or is Atlas's choice.
#[test]
fn missing_command_claims_nothing() {
    let choice = test_command(false, true);
    assert_eq!(choice, TestCommandChoice::Missing);
    assert!(!choice.runs_example_tests());
    assert!(!choice.counts_as_suite());
    assert!(!choice.is_atlas_choice());
}

/// E5 and E12. Pass shows: choosing commands and summarizing facts is pure and
/// deterministic, and summarizing does not mutate its input. Planted fault:
/// a result depending on call order, or the input facts being changed.
#[test]
fn decisions_are_deterministic_and_leave_inputs_unchanged() {
    let input = facts(true, true, 2, false);
    let before = input;
    let first = summarize(&input);
    let second = summarize(&input);
    assert_eq!(input, before);
    assert_eq!(first, second);
    assert_eq!(test_command(false, false), test_command(false, false));
    assert_eq!(example_original(false, true), example_original(false, true));
}

/// E5 original row. Pass shows: when an example test has a result on the
/// original, the E5 table decides it whether or not an existing test passed
/// actively there. Planted fault: ignoring the result on the original and
/// falling into MayRefuseOriginal or Unverified.
#[test]
fn a_result_on_original_is_decided_by_runs() {
    for active in [false, true] {
        assert_eq!(
            example_original(true, active),
            ExampleOriginal::DecidedByRuns
        );
    }
}

/// E5 original row 6. Pass shows: with no result on the original, an existing
/// test that passed actively there can let the original refuse the example
/// test. Planted fault: ignoring the active existing pass and leaving the
/// example Unverified.
#[test]
fn an_active_existing_pass_may_refuse_without_result() {
    assert_eq!(
        example_original(false, true),
        ExampleOriginal::MayRefuseOriginal
    );
}

/// E5 and E14. Pass shows: with no result on the original and no existing test
/// passing actively there, the example test is Unverified and the approval
/// pre-warns. Planted fault: a no-result example test treated as refused by the
/// original without an active existing pass.
#[test]
fn no_result_without_active_existing_pass_is_unverified() {
    assert_eq!(example_original(false, false), ExampleOriginal::Unverified);
}
