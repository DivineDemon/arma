//! Independent comparison of sealed competitive candidates.
//!
//! [`IndependentEvaluator`] scores only sealed [`EvaluationInput`] values
//! against one [`AcceptanceHarness`]. Every input must carry that harness's
//! contract digest. The harness probes correctness, tests, maintainability,
//! and performance. Cost is the token and pico-usd charge already recorded
//! on the input. Those charges stay on the race. This type does not see a
//! reservation ledger, and it does not take a findings aggregate.
//!
//! A candidate passes the harness when every correctness probe passes. The
//! quality floor is a separate minimum on all four quality dimensions. Cost
//! ranks only the candidates that meet the floor, so the cheapest passing
//! candidate is ineligible when any floor dimension is short.
//!
//! When no candidate meets the floor, the result is a synthesis that cites
//! one sealed workspace per dimension. The citation names the slot, attempt,
//! and workspace digest. It does not copy file bytes into a workspace,
//! transcript, or artifact list.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::{
    AgentBus, AttemptId, CandidateError, CapabilityLease, CompetitiveRace, EvaluationInput,
    Sha256Digest, UtcTimestamp, candidate_workspace_digest, digest_payload,
};

/// Millionths scale for a quality dimension. `1_000_000` means every probe passed.
pub const SCORE_SCALE: u64 = 1_000_000;

/// Quality axis the harness measures. Cost is compared separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QualityDimension {
    Correctness,
    Tests,
    Maintainability,
    Performance,
}

const DIMENSIONS: [QualityDimension; 4] = [
    QualityDimension::Correctness,
    QualityDimension::Tests,
    QualityDimension::Maintainability,
    QualityDimension::Performance,
];

impl QualityDimension {
    fn tag(self) -> u8 {
        match self {
            Self::Correctness => 1,
            Self::Tests => 2,
            Self::Maintainability => 3,
            Self::Performance => 4,
        }
    }
}

impl std::fmt::Display for QualityDimension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Correctness => "correctness",
            Self::Tests => "tests",
            Self::Maintainability => "maintainability",
            Self::Performance => "performance",
        })
    }
}

/// What one harness probe reads in a single candidate workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeExpect {
    /// The file contains `needle` as bytes.
    Contains { path: String, needle: String },
    /// The file exists and does not contain `needle`.
    Forbids { path: String, needle: String },
    /// The file exists and its length is at most `limit` bytes.
    MaxBytes { path: String, limit: u64 },
}

/// One check in the shared acceptance harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessProbe {
    pub id: String,
    pub dimension: QualityDimension,
    pub expect: ProbeExpect,
}

/// Shared acceptance harness. One instance scores every candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceHarness {
    pub contract_digest: Sha256Digest,
    pub probes: Vec<HarnessProbe>,
}

/// Minimum score, in millionths, for each quality dimension.
///
/// A value above [`SCORE_SCALE`] is rejected. Cost is not a floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QualityFloor {
    pub correctness: u64,
    pub tests: u64,
    pub maintainability: u64,
    pub performance: u64,
}

impl QualityFloor {
    fn get(self, dimension: QualityDimension) -> u64 {
        match dimension {
            QualityDimension::Correctness => self.correctness,
            QualityDimension::Tests => self.tests,
            QualityDimension::Maintainability => self.maintainability,
            QualityDimension::Performance => self.performance,
        }
    }

    fn allows(self, scores: &DimensionScores) -> bool {
        DIMENSIONS
            .iter()
            .all(|dimension| scores.get(*dimension) >= self.get(*dimension))
    }
}

/// One sealed input plus the workspace bytes that must hash to its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedCandidate {
    pub input: EvaluationInput,
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Result of one probe on one candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub id: String,
    pub dimension: QualityDimension,
    pub passed: bool,
}

/// Scores for one sealed candidate. Cost is the sealed charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateReport {
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub harness_digest: Sha256Digest,
    pub correctness: u64,
    pub tests: u64,
    pub maintainability: u64,
    pub performance: u64,
    pub tokens: u64,
    pub spend_pico_usd: u64,
    /// Every correctness probe passed.
    pub passes_correctness: bool,
    pub meets_floor: bool,
    pub probes: Vec<ProbeResult>,
}

impl CandidateReport {
    fn scores(&self) -> DimensionScores {
        DimensionScores {
            correctness: self.correctness,
            tests: self.tests,
            maintainability: self.maintainability,
            performance: self.performance,
        }
    }

    fn cost_key(&self) -> (u64, u64, u32) {
        (self.spend_pico_usd, self.tokens, self.slot)
    }
}

/// One dimension of a synthesis, backed by a single sealed workspace.
///
/// The witness cites the workspace digest and the probes that passed. It
/// does not carry file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimensionWitness {
    pub dimension: QualityDimension,
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub tokens: u64,
    pub spend_pico_usd: u64,
    pub score: u64,
    pub probe_ids: Vec<String>,
}

/// Who the evaluator selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// One sealed candidate meets the quality floor. Cost ranked the feasible set.
    Candidate {
        slot: u32,
        attempt_id: AttemptId,
        workspace_digest: Sha256Digest,
        tokens: u64,
        spend_pico_usd: u64,
    },
    /// No candidate meets the floor. Each dimension cites one sealed input.
    Synthesis { witnesses: Vec<DimensionWitness> },
}

/// Harness identity, per-candidate scores, and the selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationDecision {
    pub harness_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub reports: Vec<CandidateReport>,
    pub selection: Selection,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvaluatorError {
    #[error("quality floor exceeds the score scale")]
    FloorAboveScale,
    #[error("acceptance harness has no {dimension} probe")]
    IncompleteHarness { dimension: QualityDimension },
    #[error("harness probe id is empty")]
    EmptyProbeId,
    #[error("harness probe id {0} is repeated")]
    DuplicateProbe(String),
    #[error("harness probe {id} has an empty needle")]
    EmptyNeedle { id: String },
    #[error("harness probe {id} path escapes the workspace")]
    PathEscape { id: String },
    #[error("acceptance harness contract does not match the race")]
    HarnessContract,
    #[error("evaluation field is empty")]
    EmptyField,
    #[error("candidate slot {0} is sealed more than once")]
    DuplicateSlot(u32),
    #[error("candidate slot {slot} contract digest does not match the harness")]
    ContractMismatch { slot: u32 },
    #[error("candidate slot {slot} workspace bytes do not match the sealed digest")]
    DigestMismatch { slot: u32 },
    #[error("candidate slot {slot} artifact {path} does not match the workspace")]
    ArtifactMismatch { slot: u32, path: String },
    #[error("candidate slot {slot} material names another candidate")]
    ForeignMaterial { slot: u32 },
    #[error("no sealed candidate meets the quality floor and {dimension} has no evidence")]
    Uncovered { dimension: QualityDimension },
    #[error(transparent)]
    Candidate(#[from] CandidateError),
}

#[derive(Debug)]
struct CheckedProbe {
    id: String,
    dimension: QualityDimension,
    expect: CheckedExpect,
}

#[derive(Debug)]
enum CheckedExpect {
    Contains { path: String, needle: Vec<u8> },
    Forbids { path: String, needle: Vec<u8> },
    MaxBytes { path: String, limit: u64 },
}

#[derive(Debug)]
struct CheckedHarness {
    contract_digest: Sha256Digest,
    digest: Sha256Digest,
    probes: Vec<CheckedProbe>,
}

#[derive(Clone, Copy)]
struct DimensionScores {
    correctness: u64,
    tests: u64,
    maintainability: u64,
    performance: u64,
}

impl DimensionScores {
    fn get(self, dimension: QualityDimension) -> u64 {
        match dimension {
            QualityDimension::Correctness => self.correctness,
            QualityDimension::Tests => self.tests,
            QualityDimension::Maintainability => self.maintainability,
            QualityDimension::Performance => self.performance,
        }
    }
}

/// Scores sealed candidates with one harness and one quality floor.
///
/// The harness and floor are fixed at construction. [`Self::select`] and
/// [`Self::select_from_race`] cannot substitute a second harness.
#[derive(Debug)]
pub struct IndependentEvaluator {
    harness: CheckedHarness,
    floor: QualityFloor,
}

impl IndependentEvaluator {
    /// Bind one harness and one floor. Later selects reuse both.
    pub fn new(harness: AcceptanceHarness, floor: QualityFloor) -> Result<Self, EvaluatorError> {
        if DIMENSIONS
            .iter()
            .any(|dimension| floor.get(*dimension) > SCORE_SCALE)
        {
            return Err(EvaluatorError::FloorAboveScale);
        }
        Ok(Self {
            harness: check_harness(harness)?,
            floor,
        })
    }

    pub fn contract_digest(&self) -> Sha256Digest {
        self.harness.contract_digest
    }

    pub fn harness_digest(&self) -> Sha256Digest {
        self.harness.digest
    }

    /// Score `sealed` and select a candidate or an evidence-backed synthesis.
    ///
    /// Slots with no entry are not scored. Every entry must already be a
    /// sealed evaluation whose file bytes match its workspace digest.
    pub fn select(&self, sealed: &[SealedCandidate]) -> Result<EvaluationDecision, EvaluatorError> {
        if sealed.is_empty() {
            return Err(EvaluatorError::EmptyField);
        }
        let mut seen = BTreeSet::new();
        for candidate in sealed {
            if !seen.insert(candidate.input.slot) {
                return Err(EvaluatorError::DuplicateSlot(candidate.input.slot));
            }
            if candidate.input.contract_digest != self.harness.contract_digest {
                return Err(EvaluatorError::ContractMismatch {
                    slot: candidate.input.slot,
                });
            }
            if candidate_workspace_digest(&candidate.files) != candidate.input.workspace_digest {
                return Err(EvaluatorError::DigestMismatch {
                    slot: candidate.input.slot,
                });
            }
            check_artifacts(&candidate.input, &candidate.files)?;
            if names_other(candidate, sealed) {
                return Err(EvaluatorError::ForeignMaterial {
                    slot: candidate.input.slot,
                });
            }
        }
        let mut reports: Vec<CandidateReport> = sealed
            .iter()
            .map(|candidate| self.report(candidate))
            .collect();
        reports.sort_by_key(|report| report.slot);
        let selection = self.choose(&reports)?;
        Ok(EvaluationDecision {
            harness_digest: self.harness.digest,
            contract_digest: self.harness.contract_digest,
            reports,
            selection,
        })
    }

    /// Seal the race's charged slots and select.
    ///
    /// A slot with no charge is omitted. The read for each charged slot is
    /// the coordinator's slot snapshot. This method does not patch, append
    /// a transcript, or record an artifact.
    pub fn select_from_race(
        &self,
        race: &CompetitiveRace,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<EvaluationDecision, EvaluatorError> {
        if race.contract_digest() != self.harness.contract_digest {
            return Err(EvaluatorError::HarnessContract);
        }
        let mut sealed = Vec::new();
        for slot in race.slots() {
            let history = race.evaluations(bus, lease, now, slot)?;
            let Some(input) = history.last().cloned() else {
                continue;
            };
            let snapshot = race.read_slot(bus, lease, now, slot)?;
            if snapshot.attempt_id != input.attempt_id
                || snapshot.contract_digest != input.contract_digest
                || snapshot.workspace_digest != input.workspace_digest
            {
                return Err(EvaluatorError::DigestMismatch { slot });
            }
            sealed.push(SealedCandidate {
                input,
                files: snapshot.files,
            });
        }
        self.select(&sealed)
    }

    fn report(&self, candidate: &SealedCandidate) -> CandidateReport {
        let probes = self.probe_results(&candidate.files);
        let scores = score_dimensions(&probes);
        let passes_correctness = scores.correctness == SCORE_SCALE;
        CandidateReport {
            slot: candidate.input.slot,
            attempt_id: candidate.input.attempt_id,
            workspace_digest: candidate.input.workspace_digest,
            contract_digest: candidate.input.contract_digest,
            harness_digest: self.harness.digest,
            correctness: scores.correctness,
            tests: scores.tests,
            maintainability: scores.maintainability,
            performance: scores.performance,
            tokens: candidate.input.tokens,
            spend_pico_usd: candidate.input.spend_pico_usd,
            passes_correctness,
            meets_floor: self.floor.allows(&scores),
            probes,
        }
    }

    pub(crate) fn verify_merged_snapshot(
        &self,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Vec<ProbeResult>, Vec<ProbeResult>> {
        let probes = self.probe_results(files);
        let scores = score_dimensions(&probes);
        if scores.correctness == SCORE_SCALE && self.floor.allows(&scores) {
            Ok(probes)
        } else {
            Err(probes)
        }
    }

    fn probe_results(&self, files: &BTreeMap<String, Vec<u8>>) -> Vec<ProbeResult> {
        self.harness
            .probes
            .iter()
            .map(|probe| ProbeResult {
                id: probe.id.clone(),
                dimension: probe.dimension,
                passed: probe_passes(probe, files),
            })
            .collect()
    }

    fn choose(&self, reports: &[CandidateReport]) -> Result<Selection, EvaluatorError> {
        if let Some(winner) = reports
            .iter()
            .filter(|report| report.meets_floor)
            .min_by_key(|report| report.cost_key())
        {
            return Ok(Selection::Candidate {
                slot: winner.slot,
                attempt_id: winner.attempt_id,
                workspace_digest: winner.workspace_digest,
                tokens: winner.tokens,
                spend_pico_usd: winner.spend_pico_usd,
            });
        }
        let mut witnesses = Vec::with_capacity(DIMENSIONS.len());
        for dimension in DIMENSIONS {
            let Some(witness) = reports
                .iter()
                .filter(|report| report.scores().get(dimension) >= self.floor.get(dimension))
                .filter(|report| {
                    report
                        .probes
                        .iter()
                        .any(|probe| probe.dimension == dimension && probe.passed)
                })
                .min_by_key(|report| report.cost_key())
            else {
                return Err(EvaluatorError::Uncovered { dimension });
            };
            let probe_ids = witness
                .probes
                .iter()
                .filter(|probe| probe.dimension == dimension && probe.passed)
                .map(|probe| probe.id.clone())
                .collect();
            witnesses.push(DimensionWitness {
                dimension,
                slot: witness.slot,
                attempt_id: witness.attempt_id,
                workspace_digest: witness.workspace_digest,
                contract_digest: witness.contract_digest,
                tokens: witness.tokens,
                spend_pico_usd: witness.spend_pico_usd,
                score: witness.scores().get(dimension),
                probe_ids,
            });
        }
        Ok(Selection::Synthesis { witnesses })
    }
}

fn check_harness(harness: AcceptanceHarness) -> Result<CheckedHarness, EvaluatorError> {
    let mut seen = BTreeSet::new();
    let mut probes = Vec::with_capacity(harness.probes.len());
    for probe in harness.probes {
        if probe.id.is_empty() {
            return Err(EvaluatorError::EmptyProbeId);
        }
        if !seen.insert(probe.id.clone()) {
            return Err(EvaluatorError::DuplicateProbe(probe.id));
        }
        probes.push(check_probe(probe)?);
    }
    for dimension in DIMENSIONS {
        if !probes.iter().any(|probe| probe.dimension == dimension) {
            return Err(EvaluatorError::IncompleteHarness { dimension });
        }
    }
    let digest = harness_digest(harness.contract_digest, &probes);
    Ok(CheckedHarness {
        contract_digest: harness.contract_digest,
        digest,
        probes,
    })
}

fn check_probe(probe: HarnessProbe) -> Result<CheckedProbe, EvaluatorError> {
    let expect = match probe.expect {
        ProbeExpect::Contains { path, needle } => {
            let needle = needle_bytes(&probe.id, &needle)?;
            CheckedExpect::Contains {
                path: probe_path(&probe.id, &path)?,
                needle,
            }
        }
        ProbeExpect::Forbids { path, needle } => {
            let needle = needle_bytes(&probe.id, &needle)?;
            CheckedExpect::Forbids {
                path: probe_path(&probe.id, &path)?,
                needle,
            }
        }
        ProbeExpect::MaxBytes { path, limit } => CheckedExpect::MaxBytes {
            path: probe_path(&probe.id, &path)?,
            limit,
        },
    };
    Ok(CheckedProbe {
        id: probe.id,
        dimension: probe.dimension,
        expect,
    })
}

fn needle_bytes(id: &str, needle: &str) -> Result<Vec<u8>, EvaluatorError> {
    if needle.is_empty() {
        return Err(EvaluatorError::EmptyNeedle { id: id.to_string() });
    }
    Ok(needle.as_bytes().to_vec())
}

fn probe_path(id: &str, path: &str) -> Result<String, EvaluatorError> {
    crate::candidate::normalize_candidate_path(path)
        .map_err(|_| EvaluatorError::PathEscape { id: id.to_string() })
}

fn harness_digest(contract: Sha256Digest, probes: &[CheckedProbe]) -> Sha256Digest {
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&contract.0);
    for probe in probes {
        push_bytes(&mut encoded, probe.id.as_bytes());
        encoded.push(probe.dimension.tag());
        match &probe.expect {
            CheckedExpect::Contains { path, needle } => {
                encoded.push(1);
                push_bytes(&mut encoded, path.as_bytes());
                push_bytes(&mut encoded, needle);
            }
            CheckedExpect::Forbids { path, needle } => {
                encoded.push(2);
                push_bytes(&mut encoded, path.as_bytes());
                push_bytes(&mut encoded, needle);
            }
            CheckedExpect::MaxBytes { path, limit } => {
                encoded.push(3);
                push_bytes(&mut encoded, path.as_bytes());
                encoded.extend_from_slice(&limit.to_be_bytes());
            }
        }
    }
    digest_payload(&encoded)
}

fn push_bytes(encoded: &mut Vec<u8>, bytes: &[u8]) {
    encoded.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    encoded.extend_from_slice(bytes);
}

fn check_artifacts(
    input: &EvaluationInput,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), EvaluatorError> {
    let mut latest: BTreeMap<&str, &crate::CandidateArtifact> = BTreeMap::new();
    for artifact in &input.artifacts {
        if artifact.slot != input.slot || artifact.attempt_id != input.attempt_id {
            return Err(EvaluatorError::ArtifactMismatch {
                slot: input.slot,
                path: artifact.path.clone(),
            });
        }
        latest.insert(artifact.path.as_str(), artifact);
    }
    for (path, artifact) in latest {
        let Some(bytes) = files.get(path) else {
            return Err(EvaluatorError::ArtifactMismatch {
                slot: input.slot,
                path: path.to_string(),
            });
        };
        if digest_payload(bytes) != artifact.digest || bytes.len() as u64 != artifact.byte_length {
            return Err(EvaluatorError::ArtifactMismatch {
                slot: input.slot,
                path: path.to_string(),
            });
        }
    }
    Ok(())
}

fn names_other(candidate: &SealedCandidate, sealed: &[SealedCandidate]) -> bool {
    let own = candidate.input.attempt_id;
    sealed.iter().any(|other| {
        other.input.attempt_id != own
            && material_names(&candidate.files, &other.input.attempt_id.to_string())
    })
}

fn material_names(files: &BTreeMap<String, Vec<u8>>, marker: &str) -> bool {
    let marker = marker.as_bytes();
    files.keys().any(|path| contains(path.as_bytes(), marker))
        || files.values().any(|bytes| contains(bytes, marker))
}

fn probe_passes(probe: &CheckedProbe, files: &BTreeMap<String, Vec<u8>>) -> bool {
    match &probe.expect {
        CheckedExpect::Contains { path, needle } => {
            files.get(path).is_some_and(|bytes| contains(bytes, needle))
        }
        CheckedExpect::Forbids { path, needle } => files
            .get(path)
            .is_some_and(|bytes| !contains(bytes, needle)),
        CheckedExpect::MaxBytes { path, limit } => files
            .get(path)
            .is_some_and(|bytes| bytes.len() as u64 <= *limit),
    }
}

fn score_dimensions(probes: &[ProbeResult]) -> DimensionScores {
    DimensionScores {
        correctness: ratio(probes, QualityDimension::Correctness),
        tests: ratio(probes, QualityDimension::Tests),
        maintainability: ratio(probes, QualityDimension::Maintainability),
        performance: ratio(probes, QualityDimension::Performance),
    }
}

fn ratio(probes: &[ProbeResult], dimension: QualityDimension) -> u64 {
    let total = probes
        .iter()
        .filter(|probe| probe.dimension == dimension)
        .count();
    let passed = probes
        .iter()
        .filter(|probe| probe.dimension == dimension && probe.passed)
        .count();
    if total == 0 {
        return 0;
    }
    (passed as u64).saturating_mul(SCORE_SCALE) / total as u64
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
