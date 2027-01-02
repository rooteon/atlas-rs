//! Pure suite-state decisions from T8, T9, E12 and E14.
//!
//! These rules turn measured facts about a project's suite into the wording and
//! readiness the approval and report must show. A project without tests says so
//! plainly and stays able to become Ready through example tests; a broken suite
//! or a suite with no active pass is missing and at best unverified. Unrepaired
//! red tests block Ready in every state. The decisions are deterministic and
//! side-effect free: no files, process, environment, network or model is read,
//! and nothing here is connected to the runner.
//!
//! Part of #37. Running suites, measuring buildability or active passes, the T4
//! red classification and the approval wording itself are outside this module.

/// Measured facts about a project's test suite before summarizing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteFacts {
    /// Whether the original project already contains tests.
    pub tests_exist: bool,
    /// Whether the suite's build or test command succeeded.
    pub buildable: bool,
    /// Number of existing tests that passed actively on the original.
    pub active_passes: u32,
    /// Whether any red test remains that nobody asked to repair.
    pub unrepaired_red_tests: bool,
}

/// The state of a project's suite, decided in priority order by [`summarize`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteState {
    /// No tests exist. No older behavior is protected, yet Ready stays possible
    /// through example tests.
    NoTests,
    /// Tests exist but the suite cannot be built (T8).
    BrokenSuite,
    /// Tests exist and build, but not one passes actively on the original (T9).
    TestsWithoutActivePass,
    /// Tests exist, build, and at least one passes actively on the original.
    ActivePasses,
}

/// What the approval and report must say about a suite, and whether Ready is
/// still possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSummary {
    /// State chosen by the priority order of [`summarize`].
    pub state: SuiteState,
    /// True only when the suite has at least one active pass on the original.
    pub older_behavior_protected: bool,
    /// True when the approval and report must say no older behavior is
    /// protected. Always the negation of `older_behavior_protected`.
    pub no_older_behavior_protected_notice: bool,
    /// True when the suite is missing: a broken or zero-pass suite, or any
    /// unrepaired red test. A project with no tests is not missing a suite.
    pub suite_missing: bool,
    /// True when the result is at best Unverified, which is exactly when the
    /// suite is missing.
    pub at_best_unverified: bool,
    /// True when Ready is still possible, the negation of `at_best_unverified`.
    pub ready_possible: bool,
    /// True when unrepaired red tests block Ready.
    pub red_tests_block_ready: bool,
}

/// Summarizes suite facts into the state, notices and readiness the approval
/// and report must show.
///
/// State priority: no tests wins over everything; otherwise an unbuildable
/// suite is [`SuiteState::BrokenSuite`]; otherwise zero active passes is
/// [`SuiteState::TestsWithoutActivePass`]; otherwise
/// [`SuiteState::ActivePasses`]. Older behavior is protected only in
/// [`SuiteState::ActivePasses`]. Unrepaired red tests always block Ready and
/// make the suite missing, even when older behavior is protected.
pub fn summarize(facts: &SuiteFacts) -> SuiteSummary {
    let state = if !facts.tests_exist {
        SuiteState::NoTests
    } else if !facts.buildable {
        SuiteState::BrokenSuite
    } else if facts.active_passes == 0 {
        SuiteState::TestsWithoutActivePass
    } else {
        SuiteState::ActivePasses
    };
    let older_behavior_protected = state == SuiteState::ActivePasses;
    let suite_missing = matches!(
        state,
        SuiteState::BrokenSuite | SuiteState::TestsWithoutActivePass
    ) || facts.unrepaired_red_tests;
    let at_best_unverified = suite_missing;
    SuiteSummary {
        state,
        older_behavior_protected,
        no_older_behavior_protected_notice: !older_behavior_protected,
        suite_missing,
        at_best_unverified,
        ready_possible: !at_best_unverified,
        red_tests_block_ready: facts.unrepaired_red_tests,
    }
}

/// Which test command a project has, following E12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestCommandChoice {
    /// The project declares its own test command.
    Declared,
    /// The project declares none and has no tests, so the language test program
    /// is Atlas's choice for example tests (E12).
    AtlasProgram,
    /// The project has tests but declares no command; added tests have no
    /// result and the suite is missing.
    Missing,
}

impl TestCommandChoice {
    /// Whether the command runs example tests. True for [`Self::Declared`] and
    /// [`Self::AtlasProgram`], false for [`Self::Missing`].
    pub fn runs_example_tests(self) -> bool {
        matches!(self, Self::Declared | Self::AtlasProgram)
    }

    /// Whether the command counts as the project's suite. True only for
    /// [`Self::Declared`]: example tests never change this answer, and
    /// [`Self::AtlasProgram`] never turns a no-test project into one with a
    /// suite (T9).
    pub fn counts_as_suite(self) -> bool {
        matches!(self, Self::Declared)
    }

    /// Whether the command is Atlas's own choice rather than the project's.
    /// True only for [`Self::AtlasProgram`].
    pub fn is_atlas_choice(self) -> bool {
        matches!(self, Self::AtlasProgram)
    }
}

/// Chooses the test command from whether the project declared one and whether
/// the project already has tests (E12).
///
/// A declared command always wins. Otherwise a project without tests gets the
/// language test program as Atlas's choice, which runs example tests but never
/// counts as a suite. A project with tests and no declared command gets
/// [`TestCommandChoice::Missing`], so tests the coder adds have no result.
pub fn test_command(declared_by_project: bool, project_has_tests: bool) -> TestCommandChoice {
    if declared_by_project {
        TestCommandChoice::Declared
    } else if project_has_tests {
        TestCommandChoice::Missing
    } else {
        TestCommandChoice::AtlasProgram
    }
}

/// What E5 can say about an example test on the original before it runs, or
/// after its runs produced a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExampleOriginal {
    /// The example test has a result on the original, so the E5 table decides.
    DecidedByRuns,
    /// The example test has no result on the original, but an existing test
    /// passed actively there; E5 original row 6 can refuse it.
    MayRefuseOriginal,
    /// The example test has no result on the original and no existing test
    /// passed actively there. The criterion is Unverified, and the approval
    /// says so in advance.
    Unverified,
}

/// Classifies an example test on the original from whether it has a result
/// there and whether an existing test passed actively there (E5, E14).
///
/// A result on the original lets the E5 table decide. With no result, an
/// existing active pass on the original lets E5 original row 6 refuse the
/// example test. With neither, the example test is Unverified and the approval
/// pre-warns of that on the Unverified path.
pub fn example_original(
    has_result_on_original: bool,
    existing_test_active_pass: bool,
) -> ExampleOriginal {
    if has_result_on_original {
        ExampleOriginal::DecidedByRuns
    } else if existing_test_active_pass {
        ExampleOriginal::MayRefuseOriginal
    } else {
        ExampleOriginal::Unverified
    }
}
