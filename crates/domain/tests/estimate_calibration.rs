//! P19.05: ETA and token-estimate calibration engine.

use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

fn version(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn state(value: u32, coefficients: CalibrationCoefficients) -> CalibrationState {
    CalibrationState {
        version: version(value),
        digest: calibration_digest(&coefficients),
        coefficients,
    }
}

fn gates(minimum_training_samples: u32, minimum_held_out_samples: u32) -> CalibrationGates {
    CalibrationGates {
        minimum_training_samples,
        minimum_held_out_samples,
        minimum_stratum_training_samples: 0,
        max_eta_mae_millionths: 20_000_000,
        max_tokens_mae_millionths: 20_000_000,
        max_eta_abs_bias_millionths: 5_000_000,
        max_tokens_abs_bias_millionths: 5_000_000,
        min_eta_coverage_millionths: 900_000,
        min_tokens_coverage_millionths: 900_000,
    }
}

#[allow(clippy::too_many_arguments)]
fn observation(
    id: &str,
    group_id: &str,
    category: &str,
    complexity: PerformanceComplexity,
    split: CalibrationSplit,
    predicted_eta_ms: u64,
    actual_eta_ms: u64,
    predicted_tokens: u64,
    actual_tokens: u64,
) -> CalibrationObservation {
    CalibrationObservation {
        id: id.into(),
        group_id: group_id.into(),
        category: category.into(),
        complexity,
        split,
        predicted_eta_ms,
        actual_eta_ms,
        predicted_tokens,
        actual_tokens,
    }
}

fn request(
    current: CalibrationState,
    gates: CalibrationGates,
    observations: Vec<CalibrationObservation>,
) -> EstimateCalibrationRequest {
    EstimateCalibrationRequest {
        schema_version: SchemaVersion::V1,
        calibrator_id: "calibrator-p19-05".into(),
        current,
        gates,
        observations,
    }
}

fn eta_noise(index: usize) -> i64 {
    match index % 4 {
        0 => -4,
        1 => 4,
        2 => 4,
        _ => -4,
    }
}

fn token_noise(index: usize) -> i64 {
    match index % 4 {
        0 => -3,
        1 => 3,
        2 => 3,
        _ => -3,
    }
}

/// Training data has multiplicative ETA miscalibration and token overestimation
/// with balanced orthogonal noise; the fitted coefficients recover exactly.
fn accepting_request() -> EstimateCalibrationRequest {
    let mut observations = Vec::new();
    for index in 0..12_usize {
        let predicted_eta = 100 + index as u64 * 10;
        let actual_eta = (2 * predicted_eta as i64 + 50 + eta_noise(index)) as u64;
        let predicted_tokens = 500 + index as u64 * 100;
        let actual_tokens = ((predicted_tokens / 2) as i64 + 10 + token_noise(index)) as u64;
        observations.push(observation(
            &format!("train-{index:02}"),
            &format!("train-group-{}", index % 4),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            predicted_eta,
            actual_eta,
            predicted_tokens,
            actual_tokens,
        ));
    }
    for index in 0..8_usize {
        let predicted_eta = 1_000 + index as u64 * 50;
        let actual_eta = (2 * predicted_eta as i64 + 50 + eta_noise(index)) as u64;
        let predicted_tokens = 4_000 + index as u64 * 100;
        let actual_tokens = ((predicted_tokens / 2) as i64 + 10 + token_noise(index)) as u64;
        observations.push(observation(
            &format!("held-{index:02}"),
            &format!("held-group-{}", index % 4),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            predicted_eta,
            actual_eta,
            predicted_tokens,
            actual_tokens,
        ));
    }
    request(
        state(1, CalibrationCoefficients::identity()),
        gates(8, 4),
        observations,
    )
}

fn overfit_gates() -> CalibrationGates {
    CalibrationGates {
        minimum_training_samples: 4,
        minimum_held_out_samples: 4,
        minimum_stratum_training_samples: 0,
        max_eta_mae_millionths: 10_000_000,
        max_tokens_mae_millionths: 10_000_000,
        max_eta_abs_bias_millionths: 5_000_000,
        max_tokens_abs_bias_millionths: 5_000_000,
        min_eta_coverage_millionths: 800_000,
        min_tokens_coverage_millionths: 800_000,
    }
}

/// Training outcomes triple the raw estimate, while held-out outcomes are the
/// identity. The candidate fits training perfectly and fails held-out.
fn overfit_request(gates: CalibrationGates) -> EstimateCalibrationRequest {
    let mut observations = Vec::new();
    for index in 0..8_usize {
        let predicted_eta = 100 + index as u64 * 10;
        let predicted_tokens = 200 + index as u64 * 20;
        observations.push(observation(
            &format!("train-{index:02}"),
            &format!("train-group-{}", index % 2),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            predicted_eta,
            predicted_eta * 3,
            predicted_tokens,
            predicted_tokens * 3,
        ));
    }
    for index in 0..4_usize {
        let predicted_eta = 1_000 + index as u64 * 10;
        let predicted_tokens = 2_000 + index as u64 * 20;
        observations.push(observation(
            &format!("held-{index:02}"),
            &format!("held-group-{index}"),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            predicted_eta,
            predicted_eta,
            predicted_tokens,
            predicted_tokens,
        ));
    }
    request(
        state(1, CalibrationCoefficients::identity()),
        gates,
        observations,
    )
}

fn small_valid_request() -> EstimateCalibrationRequest {
    let observations = vec![
        observation(
            "train-0",
            "train-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            100,
            110,
            100,
            110,
        ),
        observation(
            "train-1",
            "train-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            200,
            210,
            200,
            210,
        ),
        observation(
            "held-0",
            "held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            300,
            310,
            300,
            310,
        ),
        observation(
            "held-1",
            "held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            400,
            410,
            400,
            410,
        ),
    ];
    request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    )
}

fn held_only_request(eta_residuals: &[u64], token_residuals: &[u64]) -> EstimateCalibrationRequest {
    assert_eq!(eta_residuals.len(), token_residuals.len());
    let observations = eta_residuals
        .iter()
        .zip(token_residuals.iter())
        .enumerate()
        .map(|(index, (&eta_residual, &token_residual))| {
            observation(
                &format!("held-{index:03}"),
                &format!("held-group-{index}"),
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::HeldOut,
                1_000,
                1_000 + eta_residual,
                2_000,
                2_000 + token_residual,
            )
        })
        .collect();
    request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    )
}

fn value_interval_width(interval: ValueInterval) -> u64 {
    interval.upper_millionths - interval.lower_millionths
}

fn signed_interval_width(interval: SignedInterval) -> u64 {
    u64::try_from(i128::from(interval.upper_millionths) - i128::from(interval.lower_millionths))
        .unwrap()
}

fn prediction<'a>(
    report: &'a EstimateCalibrationReport,
    id: &str,
) -> &'a CalibrationPredictionReport {
    report
        .predictions
        .iter()
        .find(|prediction| prediction.id == id)
        .expect("prediction exists")
}

#[test]
fn offline_fit_improves_held_out_predictive_error_and_calibration() {
    let request = accepting_request();
    let report = calibrate_estimates(&request).unwrap();

    assert!(report.accepted);
    assert!(report.reject_reasons.is_empty());
    assert_eq!(report.training_samples, 12);
    assert_eq!(report.held_out_samples, 8);
    assert_eq!(report.strata_fitted, 0);
    assert_eq!(
        report.candidate_coefficients.eta,
        AffineCalibration {
            scale_millionths: 2_000_000,
            bias_units: 50,
        }
    );
    assert_eq!(
        report.candidate_coefficients.tokens,
        AffineCalibration {
            scale_millionths: 500_000,
            bias_units: 10,
        }
    );
    assert_eq!(
        report.candidate_digest,
        calibration_digest(&report.candidate_coefficients)
    );
    assert_ne!(report.candidate_digest, request.current.digest);
    assert_eq!(report.previous_state, request.current);
    assert_eq!(report.updated_state.version, version(2));
    assert_eq!(
        report.updated_state.coefficients,
        report.candidate_coefficients
    );
    assert_eq!(report.updated_state.digest, report.candidate_digest);
    assert_eq!(report.updated_state.version.get(), 2);

    let baseline = &report.baseline;
    let candidate = &report.candidate;
    assert_eq!(candidate.eta.samples, 8);
    assert_eq!(candidate.tokens.samples, 8);
    assert_eq!(candidate.eta.mae_millionths, 4_000_000);
    assert_eq!(candidate.tokens.mae_millionths, 3_000_000);
    assert_eq!(candidate.eta.bias_millionths, 0);
    assert_eq!(candidate.tokens.bias_millionths, 0);
    assert_eq!(candidate.eta.calibration_ratio_millionths, Some(1_000_000));
    assert_eq!(
        candidate.tokens.calibration_ratio_millionths,
        Some(1_000_000)
    );
    assert_eq!(candidate.eta.coverage_millionths, Some(1_000_000));
    assert_eq!(candidate.tokens.coverage_millionths, Some(1_000_000));
    assert_eq!(candidate.eta.interval_half_width_units, Some(4));
    assert_eq!(candidate.tokens.interval_half_width_units, Some(3));

    assert!(baseline.eta.mae_millionths > candidate.eta.mae_millionths * 100);
    assert!(baseline.tokens.mae_millionths > candidate.tokens.mae_millionths * 100);
    assert!(baseline.eta.bias_millionths < 0);
    assert!(baseline.tokens.bias_millionths > 0);
    assert!(baseline.eta.calibration_ratio_millionths.unwrap() < 600_000);
    assert!(baseline.tokens.calibration_ratio_millionths.unwrap() > 1_500_000);
    assert_eq!(baseline.eta.coverage_millionths, Some(0));
    assert_eq!(baseline.tokens.coverage_millionths, Some(0));

    let eta_mae_interval = candidate.eta.mae_interval.unwrap();
    assert!(eta_mae_interval.lower_millionths <= candidate.eta.mae_millionths);
    assert!(eta_mae_interval.upper_millionths >= candidate.eta.mae_millionths);
    let eta_bias_interval = candidate.eta.bias_interval.unwrap();
    assert!(eta_bias_interval.lower_millionths <= 0);
    assert!(eta_bias_interval.upper_millionths >= 0);
    let token_bias_interval = candidate.tokens.bias_interval.unwrap();
    assert!(token_bias_interval.lower_millionths <= 0);
    assert!(token_bias_interval.upper_millionths >= 0);
    assert!(baseline.eta.bias_interval.unwrap().upper_millionths < 0);
    assert!(baseline.tokens.bias_interval.unwrap().lower_millionths > 0);
    assert!(baseline.eta.mae_interval.unwrap().upper_millionths > 0);

    assert_eq!(report.predictions.len(), 8);
    for (index, item) in report.predictions.iter().enumerate() {
        assert_eq!(item.id, format!("held-{index:02}"));
        assert!(item.candidate_eta_interval.unwrap().lower <= item.actual_eta_ms);
        assert!(item.candidate_eta_interval.unwrap().upper >= item.actual_eta_ms);
        assert!(item.candidate_tokens_interval.unwrap().lower <= item.actual_tokens);
        assert!(item.candidate_tokens_interval.unwrap().upper >= item.actual_tokens);
    }
    let first = prediction(&report, "held-00");
    assert_eq!(first.candidate_eta_ms, 2_050);
    assert_eq!(
        first.candidate_eta_interval,
        Some(UnitInterval {
            lower: 2_046,
            upper: 2_054,
        })
    );
    assert_eq!(first.candidate_tokens, 2_010);
    assert_eq!(
        first.candidate_tokens_interval,
        Some(UnitInterval {
            lower: 2_007,
            upper: 2_013,
        })
    );
}

#[test]
fn overfit_training_only_fit_fails_held_out_gates_and_keeps_version() {
    let request = overfit_request(overfit_gates());
    let report = calibrate_estimates(&request).unwrap();

    assert!(!report.accepted);
    assert_eq!(
        report.candidate_coefficients.eta,
        AffineCalibration {
            scale_millionths: 3_000_000,
            bias_units: 0,
        }
    );
    assert_eq!(
        report.candidate_coefficients.tokens,
        AffineCalibration {
            scale_millionths: 3_000_000,
            bias_units: 0,
        }
    );
    assert_eq!(report.updated_state, request.current);
    assert_eq!(report.updated_state.version, version(1));
    assert_eq!(report.updated_state.digest, request.current.digest);
    assert_eq!(report.previous_state, request.current);
    assert_eq!(
        report.candidate_digest,
        calibration_digest(&report.candidate_coefficients)
    );

    assert_eq!(report.baseline.eta.mae_millionths, 0);
    assert_eq!(report.baseline.tokens.mae_millionths, 0);
    assert_eq!(report.baseline.eta.bias_millionths, 0);
    assert_eq!(report.baseline.tokens.bias_millionths, 0);
    assert_eq!(report.baseline.eta.coverage_millionths, Some(1_000_000));
    assert_eq!(report.baseline.tokens.coverage_millionths, Some(1_000_000));
    assert!(report.candidate.eta.mae_millionths > report.baseline.eta.mae_millionths);
    assert!(report.candidate.tokens.mae_millionths > report.baseline.tokens.mae_millionths);
    assert!(report.candidate.eta.bias_millionths > report.baseline.eta.bias_millionths);
    assert!(report.candidate.tokens.bias_millionths > report.baseline.tokens.bias_millionths);
    assert_eq!(
        report.candidate.eta.calibration_ratio_millionths,
        Some(3_000_000)
    );
    assert_eq!(report.candidate.eta.coverage_millionths, Some(0));
    assert_eq!(report.candidate.tokens.coverage_millionths, Some(0));

    for reason in [
        CalibrationRejectReason::EtaMaeThresholdExceeded,
        CalibrationRejectReason::TokensMaeThresholdExceeded,
        CalibrationRejectReason::EtaBiasThresholdExceeded,
        CalibrationRejectReason::TokensBiasThresholdExceeded,
        CalibrationRejectReason::EtaCoverageThresholdNotMet,
        CalibrationRejectReason::TokensCoverageThresholdNotMet,
        CalibrationRejectReason::EtaMaeRegressed,
        CalibrationRejectReason::TokensMaeRegressed,
        CalibrationRejectReason::EtaBiasRegressed,
        CalibrationRejectReason::TokensBiasRegressed,
        CalibrationRejectReason::EtaCoverageRegressed,
        CalibrationRejectReason::TokensCoverageRegressed,
        CalibrationRejectReason::NoHeldOutImprovement,
    ] {
        assert!(
            report.reject_reasons.contains(&reason),
            "missing {reason:?}"
        );
    }

    // Even with loose absolute thresholds, held-out regression blocks promotion.
    let mut loose_gates = overfit_gates();
    loose_gates.max_eta_mae_millionths = u64::MAX;
    loose_gates.max_tokens_mae_millionths = u64::MAX;
    loose_gates.max_eta_abs_bias_millionths = u64::MAX;
    loose_gates.max_tokens_abs_bias_millionths = u64::MAX;
    loose_gates.min_eta_coverage_millionths = 0;
    loose_gates.min_tokens_coverage_millionths = 0;
    let loose_request = overfit_request(loose_gates);
    let loose_report = calibrate_estimates(&loose_request).unwrap();
    assert!(!loose_report.accepted);
    assert_eq!(loose_report.updated_state, loose_request.current);
    for reason in [
        CalibrationRejectReason::EtaMaeRegressed,
        CalibrationRejectReason::TokensMaeRegressed,
        CalibrationRejectReason::EtaBiasRegressed,
        CalibrationRejectReason::TokensBiasRegressed,
        CalibrationRejectReason::EtaCoverageRegressed,
        CalibrationRejectReason::TokensCoverageRegressed,
        CalibrationRejectReason::NoHeldOutImprovement,
    ] {
        assert!(loose_report.reject_reasons.contains(&reason));
    }
    assert!(
        !loose_report
            .reject_reasons
            .contains(&CalibrationRejectReason::EtaMaeThresholdExceeded)
    );
    assert!(
        !loose_report
            .reject_reasons
            .contains(&CalibrationRejectReason::EtaCoverageThresholdNotMet)
    );
}

#[test]
fn confidence_intervals_widen_with_noise_and_sparsity_and_narrow_with_more_data() {
    let low_residuals: Vec<u64> = (0..16)
        .map(|index| if index % 2 == 0 { 10 } else { 12 })
        .collect();
    let high_residuals: Vec<u64> = (0..16)
        .map(|index| if index % 2 == 0 { 0 } else { 22 })
        .collect();
    let low_request = held_only_request(&low_residuals, &low_residuals);
    let high_request = held_only_request(&high_residuals, &high_residuals);
    let low = calibrate_estimates(&low_request).unwrap();
    let high = calibrate_estimates(&high_request).unwrap();

    assert_eq!(low.baseline.eta.samples, 16);
    assert_eq!(low.baseline.eta.mae_millionths, 11_000_000);
    assert_eq!(high.baseline.eta.mae_millionths, 11_000_000);
    assert_eq!(high.baseline.tokens.mae_millionths, 11_000_000);
    let low_mae_interval = low.baseline.eta.mae_interval.unwrap();
    let high_mae_interval = high.baseline.eta.mae_interval.unwrap();
    assert!(value_interval_width(high_mae_interval) > value_interval_width(low_mae_interval));
    assert!(
        value_interval_width(high.baseline.tokens.mae_interval.unwrap())
            > value_interval_width(low.baseline.tokens.mae_interval.unwrap())
    );
    let low_bias_interval = low.baseline.eta.bias_interval.unwrap();
    let high_bias_interval = high.baseline.eta.bias_interval.unwrap();
    assert!(low_bias_interval.lower_millionths <= -11_000_000);
    assert!(low_bias_interval.upper_millionths >= -11_000_000);
    assert!(signed_interval_width(high_bias_interval) > signed_interval_width(low_bias_interval));
    assert!(low_mae_interval.lower_millionths <= 11_000_000);
    assert!(low_mae_interval.upper_millionths >= 11_000_000);
    assert!(high_mae_interval.lower_millionths <= 11_000_000);
    assert!(high_mae_interval.upper_millionths >= 11_000_000);
    assert_eq!(
        (
            low_mae_interval.lower_millionths,
            low_mae_interval.upper_millionths
        ),
        (10_449_780, 11_550_220)
    );
    assert_eq!(
        (
            high_mae_interval.lower_millionths,
            high_mae_interval.upper_millionths
        ),
        (4_947_562, 17_052_438)
    );
    assert_eq!(
        (
            low_bias_interval.lower_millionths,
            low_bias_interval.upper_millionths
        ),
        (-11_550_220, -10_449_780)
    );
    assert_eq!(
        (
            high_bias_interval.lower_millionths,
            high_bias_interval.upper_millionths
        ),
        (-17_052_438, -4_947_562)
    );

    let sparse_residuals: Vec<u64> = (0..4)
        .map(|index| if index % 2 == 0 { 0 } else { 22 })
        .collect();
    let dense_residuals: Vec<u64> = (0..32)
        .map(|index| if index % 2 == 0 { 0 } else { 22 })
        .collect();
    let sparse =
        calibrate_estimates(&held_only_request(&sparse_residuals, &sparse_residuals)).unwrap();
    let dense =
        calibrate_estimates(&held_only_request(&dense_residuals, &dense_residuals)).unwrap();
    assert_eq!(sparse.baseline.eta.samples, 4);
    assert_eq!(dense.baseline.eta.samples, 32);
    assert_eq!(sparse.baseline.eta.mae_millionths, 11_000_000);
    assert_eq!(dense.baseline.eta.mae_millionths, 11_000_000);
    assert!(
        value_interval_width(sparse.baseline.eta.mae_interval.unwrap())
            > value_interval_width(dense.baseline.eta.mae_interval.unwrap())
    );
    assert!(
        signed_interval_width(sparse.baseline.eta.bias_interval.unwrap())
            > signed_interval_width(dense.baseline.eta.bias_interval.unwrap())
    );
    assert!(
        value_interval_width(sparse.baseline.tokens.mae_interval.unwrap())
            > value_interval_width(dense.baseline.tokens.mae_interval.unwrap())
    );
    let sparse_mae = sparse.baseline.eta.mae_interval.unwrap();
    let dense_mae = dense.baseline.eta.mae_interval.unwrap();
    assert_eq!(
        (sparse_mae.lower_millionths, sparse_mae.upper_millionths),
        (0, 31_208_411)
    );
    assert_eq!(
        (dense_mae.lower_millionths, dense_mae.upper_millionths),
        (7_127_710, 14_872_290)
    );
    let sparse_bias = sparse.baseline.eta.bias_interval.unwrap();
    let dense_bias = dense.baseline.eta.bias_interval.unwrap();
    assert_eq!(
        (sparse_bias.lower_millionths, sparse_bias.upper_millionths),
        (-31_208_411, 9_208_411)
    );
    assert_eq!(
        (dense_bias.lower_millionths, dense_bias.upper_millionths),
        (-14_872_290, -7_127_710)
    );

    assert_eq!(calibrate_estimates(&high_request).unwrap(), high);
    let mut reversed = high_request.clone();
    reversed.observations.reverse();
    assert_eq!(calibrate_estimates(&reversed).unwrap(), high);
    assert_eq!(high.baseline.eta.coverage_millionths, None);
    assert_eq!(high.baseline.eta.interval_half_width_units, None);
    assert_eq!(high.predictions[0].baseline_eta_interval, None);
}

#[test]
fn sparse_zero_all_equal_and_zero_actual_inputs_are_handled() {
    let empty_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(4, 4),
        Vec::new(),
    );
    let empty = calibrate_estimates(&empty_request).unwrap();
    assert!(!empty.accepted);
    assert_eq!(empty.training_samples, 0);
    assert_eq!(empty.held_out_samples, 0);
    assert_eq!(empty.strata_fitted, 0);
    assert!(empty.predictions.is_empty());
    assert_eq!(
        empty.candidate_coefficients,
        empty_request.current.coefficients
    );
    assert_eq!(empty.candidate_digest, empty_request.current.digest);
    assert_eq!(empty.updated_state, empty_request.current);
    assert_eq!(empty.previous_state, empty_request.current);
    for reason in [
        CalibrationRejectReason::InsufficientTrainingSamples,
        CalibrationRejectReason::InsufficientHeldOutSamples,
        CalibrationRejectReason::NoHeldOutImprovement,
    ] {
        assert!(empty.reject_reasons.contains(&reason));
    }
    for metrics in [
        &empty.baseline.eta,
        &empty.baseline.tokens,
        &empty.candidate.eta,
        &empty.candidate.tokens,
    ] {
        assert_eq!(metrics.samples, 0);
        assert_eq!(metrics.mae_millionths, 0);
        assert_eq!(metrics.mae_interval, None);
        assert_eq!(metrics.bias_millionths, 0);
        assert_eq!(metrics.bias_interval, None);
        assert_eq!(metrics.mean_predicted_millionths, 0);
        assert_eq!(metrics.mean_actual_millionths, 0);
        assert_eq!(metrics.calibration_ratio_millionths, None);
        assert_eq!(metrics.coverage_millionths, None);
        assert_eq!(metrics.interval_half_width_units, None);
    }

    let sparse_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(4, 4),
        vec![
            observation(
                "train-0",
                "train-group",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::Training,
                100,
                120,
                50,
                60,
            ),
            observation(
                "held-0",
                "held-group",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::HeldOut,
                200,
                190,
                100,
                90,
            ),
        ],
    );
    let sparse = calibrate_estimates(&sparse_request).unwrap();
    assert!(!sparse.accepted);
    assert_eq!(sparse.training_samples, 1);
    assert_eq!(sparse.held_out_samples, 1);
    assert_eq!(
        sparse.candidate_coefficients.eta.scale_millionths,
        IDENTITY_SCALE_MILLIONTHS
    );
    assert_eq!(
        sparse.candidate_coefficients.tokens.scale_millionths,
        IDENTITY_SCALE_MILLIONTHS
    );
    assert_eq!(sparse.candidate_coefficients.eta.bias_units, 20);
    assert_eq!(sparse.candidate_coefficients.tokens.bias_units, 10);
    assert_eq!(sparse.baseline.eta.samples, 1);
    assert_eq!(sparse.baseline.eta.mae_millionths, 10_000_000);
    assert_eq!(
        sparse.baseline.eta.mae_interval,
        Some(ValueInterval {
            lower_millionths: 0,
            upper_millionths: 20_000_000,
        })
    );
    assert!(sparse.baseline.eta.bias_interval.is_some());
    assert_eq!(sparse.baseline.eta.coverage_millionths, Some(1_000_000));
    assert!(
        sparse
            .reject_reasons
            .contains(&CalibrationRejectReason::InsufficientTrainingSamples)
    );
    assert!(
        sparse
            .reject_reasons
            .contains(&CalibrationRejectReason::InsufficientHeldOutSamples)
    );

    let mut equal_observations = Vec::new();
    for index in 0..4_usize {
        let actual = if index % 2 == 0 { 90 } else { 110 };
        equal_observations.push(observation(
            &format!("train-{index}"),
            &format!("train-group-{index}"),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            100,
            actual,
            50,
            50,
        ));
    }
    for index in 0..4_usize {
        let actual = if index % 2 == 0 { 90 } else { 110 };
        equal_observations.push(observation(
            &format!("held-{index}"),
            &format!("held-group-{index}"),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            100,
            actual,
            50,
            50,
        ));
    }
    let equal_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(4, 4),
        equal_observations,
    );
    let equal = calibrate_estimates(&equal_request).unwrap();
    assert_eq!(
        equal.candidate_coefficients.eta,
        AffineCalibration {
            scale_millionths: 1_000_000,
            bias_units: 0,
        }
    );
    assert_eq!(
        equal.candidate_coefficients.tokens,
        AffineCalibration {
            scale_millionths: 1_000_000,
            bias_units: 0,
        }
    );
    assert_eq!(equal.baseline.eta.mae_millionths, 10_000_000);
    assert!(!equal.accepted);
    assert_eq!(equal.updated_state, equal_request.current);

    let zero_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        vec![
            observation(
                "held-0",
                "held-group-0",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::HeldOut,
                50,
                0,
                0,
                0,
            ),
            observation(
                "held-1",
                "held-group-1",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::HeldOut,
                0,
                0,
                0,
                0,
            ),
        ],
    );
    let zero = calibrate_estimates(&zero_request).unwrap();
    assert!(!zero.accepted);
    assert_eq!(zero.baseline.eta.mean_actual_millionths, 0);
    assert_eq!(zero.baseline.eta.mean_predicted_millionths, 25_000_000);
    assert_eq!(zero.baseline.eta.calibration_ratio_millionths, None);
    assert_eq!(zero.baseline.tokens.mean_actual_millionths, 0);
    assert_eq!(zero.baseline.tokens.mean_predicted_millionths, 0);
    assert_eq!(zero.baseline.tokens.calibration_ratio_millionths, None);
    assert_eq!(zero.baseline.eta.coverage_millionths, None);
}

#[test]
fn stratified_coefficients_apply_with_global_backoff() {
    let mut observations = Vec::new();
    for index in 0..6_usize {
        let predicted_eta = 100 + index as u64 * 10;
        let predicted_tokens = 100 + index as u64 * 20;
        observations.push(observation(
            &format!("train-coding-{index}"),
            &format!("train-coding-group-{}", index % 2),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            predicted_eta,
            predicted_eta * 2,
            predicted_tokens,
            predicted_tokens / 2,
        ));
    }
    for index in 0..2_usize {
        let predicted_eta = 100 + index as u64 * 10;
        let predicted_tokens = 100 + index as u64 * 20;
        observations.push(observation(
            &format!("train-docs-{index}"),
            &format!("train-docs-group-{index}"),
            "docs",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            predicted_eta,
            predicted_eta,
            predicted_tokens,
            predicted_tokens,
        ));
    }
    for index in 0..2_usize {
        let predicted_eta = 1_000 + index as u64 * 100;
        let predicted_tokens = 200 + index as u64 * 200;
        observations.push(observation(
            &format!("held-coding-{index}"),
            &format!("held-coding-group-{index}"),
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            predicted_eta,
            predicted_eta * 2,
            predicted_tokens,
            predicted_tokens / 2,
        ));
        observations.push(observation(
            &format!("held-docs-{index}"),
            &format!("held-docs-group-{index}"),
            "docs",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            predicted_eta,
            predicted_eta,
            predicted_tokens,
            predicted_tokens,
        ));
    }
    let mut gate = gates(8, 4);
    gate.minimum_stratum_training_samples = 4;
    let request = request(
        state(1, CalibrationCoefficients::identity()),
        gate,
        observations,
    );
    let report = calibrate_estimates(&request).unwrap();

    assert_eq!(report.strata_fitted, 1);
    assert_eq!(report.candidate_coefficients.strata.len(), 1);
    let stratum = &report.candidate_coefficients.strata[0];
    assert_eq!(stratum.category, "coding");
    assert_eq!(stratum.complexity, PerformanceComplexity::Standard);
    assert_eq!(
        stratum.eta,
        AffineCalibration {
            scale_millionths: 2_000_000,
            bias_units: 0,
        }
    );
    assert_eq!(
        stratum.tokens,
        AffineCalibration {
            scale_millionths: 500_000,
            bias_units: 0,
        }
    );
    assert_ne!(report.candidate_coefficients.eta, stratum.eta);
    assert_ne!(report.candidate_coefficients.tokens, stratum.tokens);

    let coding = apply_calibration_coefficients(
        &report.candidate_coefficients,
        "coding",
        PerformanceComplexity::Standard,
        1_000,
        200,
    )
    .unwrap();
    assert_eq!(
        coding,
        CalibratedEstimates {
            eta_ms: 2_000,
            tokens: 100,
        }
    );
    let coding_prediction = prediction(&report, "held-coding-0");
    assert_eq!(coding_prediction.candidate_eta_ms, 2_000);
    assert_eq!(coding_prediction.candidate_tokens, 100);

    let docs = apply_calibration_coefficients(
        &report.candidate_coefficients,
        "docs",
        PerformanceComplexity::Standard,
        1_000,
        200,
    )
    .unwrap();
    let docs_prediction = prediction(&report, "held-docs-0");
    assert_eq!(docs.eta_ms, docs_prediction.candidate_eta_ms);
    assert_eq!(docs.tokens, docs_prediction.candidate_tokens);
    assert_ne!(docs.eta_ms, 1_000);
    assert_ne!(
        docs,
        apply_calibration_coefficients(
            &report.candidate_coefficients,
            "coding",
            PerformanceComplexity::Standard,
            1_000,
            200,
        )
        .unwrap()
    );

    let research = apply_calibration_coefficients(
        &report.candidate_coefficients,
        "research",
        PerformanceComplexity::Complex,
        1_000,
        200,
    )
    .unwrap();
    assert_eq!(research, docs);
}

#[test]
fn invalid_inputs_ranges_schema_leakage_and_duplicates_are_rejected() {
    let base = small_valid_request();
    assert!(calibrate_estimates(&base).unwrap().accepted);

    let expect_error = |mutate: &dyn Fn(&mut EstimateCalibrationRequest),
                        expected: EstimateCalibrationError| {
        let mut request = base.clone();
        mutate(&mut request);
        assert_eq!(calibrate_estimates(&request).unwrap_err(), expected);
    };

    expect_error(
        &|request| {
            request.schema_version = SchemaVersion::new(version(2));
        },
        EstimateCalibrationError::UnsupportedSchema(SchemaVersion::new(version(2))),
    );
    expect_error(
        &|request| request.calibrator_id = " ".into(),
        EstimateCalibrationError::BlankField {
            field: "calibrator_id",
        },
    );
    expect_error(
        &|request| request.observations[0].id = " ".into(),
        EstimateCalibrationError::BlankField {
            field: "observation.id",
        },
    );
    expect_error(
        &|request| request.observations[0].group_id = " ".into(),
        EstimateCalibrationError::BlankField {
            field: "observation.group_id",
        },
    );
    expect_error(
        &|request| request.observations[0].category = " ".into(),
        EstimateCalibrationError::BlankField {
            field: "observation.category",
        },
    );
    expect_error(
        &|request| {
            request
                .current
                .coefficients
                .strata
                .push(StratumCalibration {
                    category: " ".into(),
                    complexity: PerformanceComplexity::Standard,
                    eta: AffineCalibration::identity(),
                    tokens: AffineCalibration::identity(),
                });
        },
        EstimateCalibrationError::BlankField {
            field: "coefficients.strata.category",
        },
    );
    expect_error(
        &|request| request.current.digest = Sha256Digest([0; 32]),
        EstimateCalibrationError::ZeroDigest {
            field: "current.digest",
        },
    );
    expect_error(
        &|request| request.current.digest.0[0] ^= 0xff,
        EstimateCalibrationError::DigestMismatch {
            field: "current.digest",
        },
    );
    expect_error(
        &|request| request.current.coefficients.eta.scale_millionths = 0,
        EstimateCalibrationError::InvalidScale {
            field: "coefficients.eta.scale_millionths",
            scale_millionths: 0,
        },
    );
    expect_error(
        &|request| {
            request.current.coefficients.tokens.scale_millionths = MAX_SCALE_MILLIONTHS + 1;
        },
        EstimateCalibrationError::InvalidScale {
            field: "coefficients.tokens.scale_millionths",
            scale_millionths: MAX_SCALE_MILLIONTHS + 1,
        },
    );
    expect_error(
        &|request| {
            request
                .current
                .coefficients
                .strata
                .push(StratumCalibration {
                    category: "coding".into(),
                    complexity: PerformanceComplexity::Standard,
                    eta: AffineCalibration {
                        scale_millionths: 0,
                        bias_units: 0,
                    },
                    tokens: AffineCalibration::identity(),
                });
        },
        EstimateCalibrationError::InvalidScale {
            field: "coefficients.strata.eta.scale_millionths",
            scale_millionths: 0,
        },
    );
    expect_error(
        &|request| {
            request.current.coefficients.tokens.bias_units = MAX_ABS_BIAS_UNITS + 1;
        },
        EstimateCalibrationError::BiasOutOfRange {
            field: "coefficients.tokens.bias_units",
            bias_units: MAX_ABS_BIAS_UNITS + 1,
        },
    );
    expect_error(
        &|request| {
            request.current.coefficients.eta.bias_units = -MAX_ABS_BIAS_UNITS - 1;
        },
        EstimateCalibrationError::BiasOutOfRange {
            field: "coefficients.eta.bias_units",
            bias_units: -MAX_ABS_BIAS_UNITS - 1,
        },
    );
    expect_error(
        &|request| {
            let stratum = StratumCalibration {
                category: "coding".into(),
                complexity: PerformanceComplexity::Standard,
                eta: AffineCalibration::identity(),
                tokens: AffineCalibration::identity(),
            };
            request.current.coefficients.strata.push(stratum.clone());
            request.current.coefficients.strata.push(stratum);
        },
        EstimateCalibrationError::DuplicateStratum {
            category: "coding".into(),
            complexity: PerformanceComplexity::Standard,
        },
    );
    expect_error(
        &|request| request.gates.minimum_training_samples = 0,
        EstimateCalibrationError::InvalidGate {
            field: "gates.minimum_training_samples",
        },
    );
    expect_error(
        &|request| request.gates.minimum_held_out_samples = 0,
        EstimateCalibrationError::InvalidGate {
            field: "gates.minimum_held_out_samples",
        },
    );
    expect_error(
        &|request| request.gates.min_eta_coverage_millionths = 1_000_001,
        EstimateCalibrationError::InvalidGate {
            field: "gates.min_eta_coverage_millionths",
        },
    );
    expect_error(
        &|request| request.gates.min_tokens_coverage_millionths = 1_000_001,
        EstimateCalibrationError::InvalidGate {
            field: "gates.min_tokens_coverage_millionths",
        },
    );
    expect_error(
        &|request| {
            request.observations[2].id = request.observations[0].id.clone();
        },
        EstimateCalibrationError::DuplicateObservation("train-0".into()),
    );
    expect_error(
        &|request| {
            request.observations[2].group_id = request.observations[0].group_id.clone();
        },
        EstimateCalibrationError::SplitLeakage {
            group: "train-group".into(),
            first_id: "held-0".into(),
            second_id: "train-0".into(),
        },
    );
}

#[test]
fn overflow_and_version_exhaustion_fail_closed() {
    let mut coefficients = CalibrationCoefficients::identity();
    coefficients.eta = AffineCalibration {
        scale_millionths: 2_000_000,
        bias_units: 0,
    };
    let overflow_request = request(
        state(1, coefficients),
        gates(1, 1),
        vec![observation(
            "held-0",
            "held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            u64::MAX,
            1,
            0,
            0,
        )],
    );
    assert_eq!(
        calibrate_estimates(&overflow_request).unwrap_err(),
        EstimateCalibrationError::Overflow
    );

    let fit_overflow_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        vec![
            observation(
                "train-0",
                "train-group",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::Training,
                u64::MAX,
                u64::MAX,
                0,
                0,
            ),
            observation(
                "held-0",
                "held-group",
                "coding",
                PerformanceComplexity::Standard,
                CalibrationSplit::HeldOut,
                0,
                0,
                0,
                0,
            ),
        ],
    );
    assert_eq!(
        calibrate_estimates(&fit_overflow_request).unwrap_err(),
        EstimateCalibrationError::Overflow
    );

    let mut exhausted = accepting_request();
    exhausted.current.version = version(u32::MAX);
    assert_eq!(
        calibrate_estimates(&exhausted).unwrap_err(),
        EstimateCalibrationError::VersionExhausted
    );

    let mut rejected_at_max = overfit_request(overfit_gates());
    rejected_at_max.current.version = version(u32::MAX);
    let report = calibrate_estimates(&rejected_at_max).unwrap();
    assert!(!report.accepted);
    assert_eq!(report.updated_state.version, version(u32::MAX));
    assert_eq!(report.updated_state, rejected_at_max.current);
}

fn assert_unknown_field_rejected<T>(value: &T, key: &str)
where
    T: Serialize + DeserializeOwned,
{
    let mut json = serde_json::to_value(value).unwrap();
    json.as_object_mut()
        .unwrap()
        .insert(key.into(), json!({"reasoning": "hidden"}));
    assert!(
        serde_json::from_value::<T>(json).is_err(),
        "type should reject unknown field {key}"
    );
}

#[test]
fn schema_rejects_unknown_fields_and_private_reasoning_like_keys() {
    let request = accepting_request();
    let report = calibrate_estimates(&request).unwrap();
    let request_round_trip: EstimateCalibrationRequest =
        serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
    assert_eq!(request_round_trip, request);
    let report_round_trip: EstimateCalibrationReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(report_round_trip, report);

    for key in ["private_reasoning", "chain_of_thought", "verdict"] {
        assert_unknown_field_rejected(&request, key);
        assert_unknown_field_rejected(&report, key);
        assert_unknown_field_rejected(&request.current, key);
        assert_unknown_field_rejected(&request.current.coefficients, key);
        assert_unknown_field_rejected(&request.current.coefficients.eta, key);
        assert_unknown_field_rejected(&request.gates, key);
        assert_unknown_field_rejected(&request.observations[0], key);
        assert_unknown_field_rejected(&report.baseline, key);
        assert_unknown_field_rejected(&report.baseline.eta, key);
        assert_unknown_field_rejected(&report.predictions[0], key);
        let stratum = StratumCalibration {
            category: "coding".into(),
            complexity: PerformanceComplexity::Standard,
            eta: AffineCalibration::identity(),
            tokens: AffineCalibration::identity(),
        };
        assert_unknown_field_rejected(&stratum, key);
    }

    let mut nested = serde_json::to_value(&request).unwrap();
    nested["observations"][0]
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<EstimateCalibrationRequest>(nested).is_err());

    let mut nested_state = serde_json::to_value(&request).unwrap();
    nested_state["current"]
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), json!("hidden"));
    assert!(serde_json::from_value::<EstimateCalibrationRequest>(nested_state).is_err());

    let mut zero_version = serde_json::to_value(&request).unwrap();
    zero_version["current"]["version"] = json!(0);
    assert!(serde_json::from_value::<EstimateCalibrationRequest>(zero_version).is_err());

    assert!(serde_json::from_str::<CalibrationSplit>("\"validation\"").is_err());
    assert!(serde_json::from_str::<CalibrationRejectReason>("\"trusted\"").is_err());

    for split in CalibrationSplit::ALL {
        assert_eq!(
            serde_json::to_string(&split).unwrap(),
            format!("\"{}\"", split.as_str())
        );
    }
    let mut names: Vec<&str> = CalibrationRejectReason::ALL
        .into_iter()
        .map(CalibrationRejectReason::as_str)
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CalibrationRejectReason::ALL.len());
}

#[test]
fn deterministic_order_independence_report_round_trip_and_digest() {
    let input_request = accepting_request();
    let report = calibrate_estimates(&input_request).unwrap();
    let mut reversed = input_request.clone();
    reversed.observations.reverse();
    let reversed_report = calibrate_estimates(&reversed).unwrap();
    assert_eq!(reversed_report, report);
    assert_eq!(
        serde_json::to_string(&reversed_report).unwrap(),
        serde_json::to_string(&report).unwrap()
    );

    let ids: Vec<&str> = report
        .predictions
        .iter()
        .map(|prediction| prediction.id.as_str())
        .collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort_unstable();
    assert_eq!(ids, sorted_ids);

    let mut shuffled = input_request.clone();
    shuffled.observations.swap(0, 17);
    shuffled.observations.swap(5, 11);
    shuffled.observations.swap(3, 15);
    assert_eq!(calibrate_estimates(&shuffled).unwrap(), report);

    let stratum_a = StratumCalibration {
        category: "coding".into(),
        complexity: PerformanceComplexity::Standard,
        eta: AffineCalibration {
            scale_millionths: 2_000_000,
            bias_units: 5,
        },
        tokens: AffineCalibration::identity(),
    };
    let stratum_b = StratumCalibration {
        category: "docs".into(),
        complexity: PerformanceComplexity::Complex,
        eta: AffineCalibration::identity(),
        tokens: AffineCalibration {
            scale_millionths: 500_000,
            bias_units: -2,
        },
    };
    let sorted_coefficients = CalibrationCoefficients {
        eta: AffineCalibration::identity(),
        tokens: AffineCalibration::identity(),
        strata: vec![stratum_a.clone(), stratum_b.clone()],
    };
    let reversed_coefficients = CalibrationCoefficients {
        eta: AffineCalibration::identity(),
        tokens: AffineCalibration::identity(),
        strata: vec![stratum_b, stratum_a],
    };
    assert_eq!(
        calibration_digest(&sorted_coefficients),
        calibration_digest(&reversed_coefficients)
    );
    let mut changed_coefficients = sorted_coefficients.clone();
    changed_coefficients.eta.bias_units = 6;
    assert_ne!(
        calibration_digest(&changed_coefficients),
        calibration_digest(&sorted_coefficients)
    );

    let sorted_request = request(
        state(1, sorted_coefficients.clone()),
        gates(1, 1),
        Vec::new(),
    );
    let reversed_request = request(state(1, reversed_coefficients), gates(1, 1), Vec::new());
    let sorted_report = calibrate_estimates(&sorted_request).unwrap();
    let reversed_state_report = calibrate_estimates(&reversed_request).unwrap();
    assert_eq!(sorted_report, reversed_state_report);
    assert!(!sorted_report.accepted);
    assert_eq!(
        sorted_report.previous_state.coefficients,
        sorted_coefficients
    );
    assert_eq!(sorted_report.candidate_coefficients, sorted_coefficients);
    assert_eq!(sorted_report.updated_state, sorted_report.previous_state);
}

#[test]
fn zero_and_negative_slopes_clamp_to_minimum_scale() {
    let mut observations = Vec::new();
    for index in 0..3_usize {
        observations.push(observation(
            &format!("zero-train-{index}"),
            "zero-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            100 + index as u64 * 10,
            500,
            300 + index as u64 * 10,
            700,
        ));
    }
    for index in 0..2_usize {
        observations.push(observation(
            &format!("zero-held-{index}"),
            "zero-held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            1000 + index as u64 * 10,
            2000,
            3000 + index as u64 * 10,
            4000,
        ));
    }
    let zero_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    );
    let zero_report = calibrate_estimates(&zero_request).unwrap();
    assert_eq!(
        zero_report.candidate_coefficients.eta.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );
    assert_eq!(
        zero_report.candidate_coefficients.tokens.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );

    let mut observations = Vec::new();
    for index in 0..3_usize {
        observations.push(observation(
            &format!("neg-train-{index}"),
            "neg-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            100 + index as u64 * 10,
            300 - index as u64 * 100,
            300 + index as u64 * 10,
            300 - index as u64 * 100,
        ));
    }
    for index in 0..2_usize {
        observations.push(observation(
            &format!("neg-held-{index}"),
            "neg-held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            1000 + index as u64 * 10,
            2000 - index as u64 * 100,
            3000 + index as u64 * 10,
            2000 - index as u64 * 100,
        ));
    }
    let neg_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    );
    let neg_report = calibrate_estimates(&neg_request).unwrap();
    assert_eq!(
        neg_report.candidate_coefficients.eta.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );
    assert_eq!(
        neg_report.candidate_coefficients.tokens.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );
}

#[test]
fn determined_slope_rounding_and_upper_clamp() {
    let observations = vec![
        observation(
            "round0",
            "round-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            0,
            0,
            0,
            0,
        ),
        observation(
            "round1",
            "round-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            4_000_000,
            1,
            4_000_000,
            1,
        ),
        observation(
            "round-held",
            "round-held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            1_000,
            1_000,
            1_000,
            1_000,
        ),
    ];
    let round_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    );
    let round_report = calibrate_estimates(&round_request).unwrap();
    assert_eq!(
        round_report.candidate_coefficients.eta.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );
    assert_eq!(
        round_report.candidate_coefficients.tokens.scale_millionths,
        MIN_SCALE_MILLIONTHS
    );

    let observations = vec![
        observation(
            "upper0",
            "upper-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            0,
            0,
            0,
            0,
        ),
        observation(
            "upper1",
            "upper-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            1,
            11,
            1,
            11,
        ),
        observation(
            "upper-held",
            "upper-held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            1_000,
            1_000,
            1_000,
            1_000,
        ),
    ];
    let upper_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    );
    let upper_report = calibrate_estimates(&upper_request).unwrap();
    assert_eq!(
        upper_report.candidate_coefficients.eta.scale_millionths,
        MAX_SCALE_MILLIONTHS
    );
    assert_eq!(
        upper_report.candidate_coefficients.tokens.scale_millionths,
        MAX_SCALE_MILLIONTHS
    );

    let observations = vec![
        observation(
            "in0",
            "in-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            0,
            0,
            0,
            0,
        ),
        observation(
            "in1",
            "in-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::Training,
            1,
            3,
            1,
            3,
        ),
        observation(
            "in-held",
            "in-held-group",
            "coding",
            PerformanceComplexity::Standard,
            CalibrationSplit::HeldOut,
            1_000,
            1_000,
            1_000,
            1_000,
        ),
    ];
    let in_request = request(
        state(1, CalibrationCoefficients::identity()),
        gates(1, 1),
        observations,
    );
    let in_report = calibrate_estimates(&in_request).unwrap();
    assert_eq!(
        in_report.candidate_coefficients.eta.scale_millionths,
        3_000_000
    );
    assert_eq!(
        in_report.candidate_coefficients.tokens.scale_millionths,
        3_000_000
    );
}
