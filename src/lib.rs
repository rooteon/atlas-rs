//! Pure decision reducer. See LAW.md for the trust boundary.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
pub mod agents;
pub mod calls;
pub mod check_suite;
#[cfg(target_os = "linux")]
pub mod context;
pub mod evidence;
#[cfg(target_os = "linux")]
pub mod execution;
#[cfg(target_os = "linux")]
pub mod governor;
#[cfg(target_os = "linux")]
pub mod hosts;
pub mod protection;
#[cfg(target_os = "linux")]
pub mod recovery;
#[cfg(target_os = "linux")]
pub mod router;
#[cfg(target_os = "linux")]
pub mod semantic;
#[cfg(target_os = "linux")]
pub mod skills;
#[cfg(target_os = "linux")]
pub mod standards;
pub mod verdict;
#[cfg(target_os = "linux")]
pub mod weave;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub struct Id(pub [u8; 32]);
impl Id {
    pub fn digest(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }
    fn valid(self) -> bool {
        self.0 != [0; 32]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub baseline: Id,
    pub policy: Id,
    pub environment: Id,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub run: Id,
    pub task: Id,
    pub snapshot: Snapshot,
    pub combined: bool,
    pub protected: bool,
    pub total_tokens: u64,
    pub verification_reserve: u64,
    pub keep_free_mib: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Check {
    Tests,
    Adequacy,
    Coverage,
    Scope,
    Schema,
    Correctness,
    Quality,
    Security,
    Differential,
    Integration,
    ProtectedTree,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Actor {
    Supervisor,
    Runner,
    SpecReviewer,
    QualityReviewer,
    SecurityReviewer,
    IntegrationReviewer,
    Protector,
    Human,
}
impl Check {
    pub fn authority(self) -> Actor {
        use Actor::*;
        match self {
            Self::Correctness => SpecReviewer,
            Self::Quality => QualityReviewer,
            Self::Security => SecurityReviewer,
            Self::Integration => IntegrationReviewer,
            Self::ProtectedTree => Protector,
            _ => Runner,
        }
    }
}
impl Contract {
    pub fn required(self) -> impl Iterator<Item = Check> {
        use Check::*;
        [
            Tests,
            Adequacy,
            Coverage,
            Scope,
            Schema,
            Correctness,
            Quality,
            Security,
        ]
        .into_iter()
        .chain(self.combined.then_some(Differential))
        .chain(self.combined.then_some(Integration))
        .chain(self.protected.then_some(ProtectedTree))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    /// Effective headroom after all existing reservations, sampled by a serialized host.
    pub available_mib: Option<u64>,
    pub peak_mib: u64,
    pub tokens: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Finding {
    Pass,
    Fail,
    Infrastructure,
    Unknown,
    TestRun {
        runner_ok: bool,
        passed: u64,
        collected: bool,
    },
    Protection(protection::Comparison),
    Review {
        critical: u32,
        high: u32,
        advisory: u32,
    },
}
impl Finding {
    fn classify(self, check: Check) -> Result<Status, Refusal> {
        use Check::*;
        let ok = match (check, self) {
            (_, Self::Fail) => false,
            (_, Self::Infrastructure) => return Ok(Status::Retry),
            (
                Tests,
                Self::TestRun {
                    runner_ok,
                    passed,
                    collected,
                },
            ) => runner_ok && passed > 0 && collected,
            (ProtectedTree, Self::Protection(c)) => c.admissible(),
            (
                Correctness | Quality | Security | Integration,
                Self::Review { critical, high, .. },
            ) => critical == 0 && high == 0,
            (Adequacy | Coverage | Scope | Schema | Differential, Self::Pass) => true,
            _ => return Err(Refusal::Invalid),
        };
        Ok(if ok { Status::Passed } else { Status::Failed })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    StartDraft {
        cost: Cost,
    },
    Submit {
        draft: Id,
        tree: Id,
    },
    StartRuncheck {
        ticket: Id,
        command: Id,
        cost: Cost,
    },
    StartCheck {
        ticket: Id,
        check: Check,
        cost: Cost,
    },
    Report {
        lease: Id,
        check: Check,
        finding: Finding,
        artifact: Id,
    },
    Approve {
        ticket: Id,
        reviewed_head: Id,
        observed: Snapshot,
    },
    Invalidate {
        reason: Id,
    },
    Uncertain {
        reason: Id,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub previous: Id,
    pub actor: Actor,
    pub action: Action,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Phase {
    Frozen,
    Drafting,
    Checking,
    Blocked,
    Ready,
    Approved,
    Invalidated,
    Suspended,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Invalid,
    Stale,
    Forbidden,
    WrongPhase,
    WaitMemory,
    Budget,
    RetryLimit,
    Duplicate,
    NotRequired,
    Outstanding,
    Encoding,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Running(Id),
    Retry,
    Passed,
    Failed,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Kernel {
    contract: Contract,
    head: Id,
    phase: Phase,
    ticket: Option<Id>,
    trees: Vec<Id>,
    states: BTreeMap<Check, Status>,
    retries: u8,
    tokens: u64,
}

fn commit(value: &impl Serialize) -> Result<Id, Refusal> {
    let mut hash = Sha256::new();
    hash.update(b"atlas-kernel/v1\0");
    hash.update(serde_json::to_vec(value).map_err(|_| Refusal::Encoding)?);
    Ok(Id(hash.finalize().into()))
}
impl Kernel {
    pub fn freeze(c: Contract) -> Result<Self, Refusal> {
        let s = c.snapshot;
        if ![c.run, c.task, s.baseline, s.policy, s.environment]
            .into_iter()
            .all(Id::valid)
            || c.total_tokens <= c.verification_reserve
            || c.verification_reserve == 0
            || c.keep_free_mib == 0
        {
            return Err(Refusal::Invalid);
        }
        Ok(Self {
            contract: c,
            head: commit(&c)?,
            phase: Phase::Frozen,
            ticket: None,
            trees: vec![],
            states: BTreeMap::new(),
            retries: 0,
            tokens: c.total_tokens,
        })
    }
    pub fn head(&self) -> Id {
        self.head
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn ticket(&self) -> Option<Id> {
        self.ticket
    }
    pub fn remaining_tokens(&self) -> u64 {
        self.tokens
    }
    /// Outstanding obligations without a live lease. Resource and retry guards
    /// still apply. A terminal or pre-submission state exposes no work.
    pub fn pending(&self) -> impl Iterator<Item = Check> + '_ {
        self.contract.required().filter(|c| {
            matches!(self.phase, Phase::Checking | Phase::Blocked)
                && matches!(self.states.get(c), None | Some(Status::Retry))
        })
    }
    pub fn lease(&self, c: Check) -> Option<Id> {
        if !matches!(self.phase, Phase::Checking | Phase::Blocked) {
            return None;
        }
        match self.states.get(&c) {
            Some(Status::Running(id)) => Some(*id),
            _ => None,
        }
    }
    fn available_after(&self, c: Cost, reserve: u64) -> Result<u64, Refusal> {
        if c.tokens == 0 || c.peak_mib == 0 {
            return Err(Refusal::Invalid);
        }
        if c.available_mib
            .and_then(|n| n.checked_sub(self.contract.keep_free_mib))
            .is_none_or(|n| n < c.peak_mib)
        {
            return Err(Refusal::WaitMemory);
        }
        self.tokens
            .checked_sub(c.tokens)
            .filter(|n| *n >= reserve)
            .ok_or(Refusal::Budget)
    }
    /// Failed actions leave all fields untouched. The caller owns durable serialization.
    pub fn apply(&mut self, e: Event) -> Result<Id, Refusal> {
        use Action::*;
        use Phase::*;
        use Refusal::*;
        if e.previous != self.head {
            return Err(Stale);
        }
        let authority = match e.action {
            Report { check, .. } => check.authority(),
            Approve { .. } => Actor::Human,
            _ => Actor::Supervisor,
        };
        if e.actor != authority {
            return Err(Forbidden);
        }
        if matches!(self.phase, Invalidated | Suspended) {
            return Err(WrongPhase);
        }
        let next = commit(&e)?;
        match e.action {
            Invalidate { reason } | Uncertain { reason } => {
                if !reason.valid() {
                    return Err(Invalid);
                }
                self.phase = if matches!(e.action, Invalidate { .. }) {
                    Invalidated
                } else {
                    Suspended
                };
                self.ticket = None;
            }
            StartDraft { cost } => {
                if !matches!(self.phase, Frozen | Blocked) {
                    return Err(WrongPhase);
                }
                if self
                    .states
                    .values()
                    .any(|s| matches!(s, Status::Running(_)))
                {
                    return Err(Outstanding);
                }
                if self.trees.len() >= 3 {
                    return Err(RetryLimit);
                }
                self.tokens = self.available_after(cost, self.contract.verification_reserve)?;
                self.states.clear();
                self.ticket = None;
                self.phase = Drafting;
            }
            Submit { draft, tree } => {
                if self.phase != Drafting {
                    return Err(WrongPhase);
                }
                if draft != self.head {
                    return Err(Stale);
                }
                if !tree.valid() || tree == self.contract.snapshot.baseline {
                    return Err(Invalid);
                }
                if self.trees.contains(&tree) {
                    return Err(Duplicate);
                }
                self.trees.push(tree);
                self.ticket = Some(next);
                self.phase = Checking;
            }
            StartCheck { .. } | StartRuncheck { .. } => {
                let (ticket, check, cost) = match e.action {
                    StartRuncheck {
                        ticket,
                        command,
                        cost,
                    } => {
                        if !command.valid() {
                            return Err(Invalid);
                        }
                        (ticket, Check::Tests, cost)
                    }
                    StartCheck {
                        ticket,
                        check,
                        cost,
                    } => (ticket, check, cost),
                    _ => unreachable!(),
                };
                if !matches!(self.phase, Checking | Blocked) {
                    return Err(WrongPhase);
                }
                if self.ticket != Some(ticket) {
                    return Err(Stale);
                }
                if !self.contract.required().any(|c| c == check) {
                    return Err(NotRequired);
                }
                let retry = match self.states.get(&check) {
                    None => false,
                    Some(Status::Retry) => true,
                    _ => return Err(Duplicate),
                };
                if retry && self.retries >= 2 {
                    return Err(RetryLimit);
                }
                self.tokens = self.available_after(cost, 0)?;
                self.retries += u8::from(retry);
                self.states.insert(check, Status::Running(next));
            }
            Report {
                lease,
                check,
                finding,
                artifact,
            } => {
                if !artifact.valid() {
                    return Err(Invalid);
                }
                if self.lease(check) != Some(lease) {
                    return Err(Stale);
                }
                let status = match finding {
                    Finding::Unknown => {
                        self.phase = Suspended;
                        self.ticket = None;
                        self.head = next;
                        return Ok(next);
                    }
                    other => other.classify(check)?,
                };
                self.states.insert(check, status);
                if self.states.values().any(|s| *s == Status::Failed) {
                    self.phase = Blocked
                } else if self
                    .contract
                    .required()
                    .all(|c| self.states.get(&c) == Some(&Status::Passed))
                {
                    self.phase = Ready
                }
            }
            Approve {
                ticket,
                reviewed_head,
                observed,
            } => {
                if self.phase != Ready {
                    return Err(WrongPhase);
                }
                if self.ticket != Some(ticket)
                    || reviewed_head != self.head
                    || observed != self.contract.snapshot
                {
                    return Err(Stale);
                }
                self.phase = Approved;
            }
        }
        self.head = next;
        Ok(next)
    }
}
