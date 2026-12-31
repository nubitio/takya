//! Combined allow / step-up / deny policy for Key Attestation + Play Integrity.

use serde::Serialize;
use takya_attestation::{AttestationReport, SecurityLevel};

use crate::play_integrity::IntegrityVerdict;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    StepUp,
    Deny,
}

#[derive(Clone, Debug, Serialize)]
pub struct CombinedDecision {
    pub decision: Decision,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CombinedPolicy {
    pub require_play_integrity: bool,
    pub min_security_level: SecurityLevel,
}

impl Default for CombinedPolicy {
    fn default() -> Self {
        Self {
            require_play_integrity: false,
            min_security_level: SecurityLevel::TrustedEnvironment,
        }
    }
}

pub fn combine(
    policy: &CombinedPolicy,
    attestation: &AttestationReport,
    integrity: Option<&IntegrityVerdict>,
    expected_nonce: &str,
    expected_package: &str,
) -> CombinedDecision {
    let mut reasons = Vec::new();
    if !attestation.valid {
        reasons.extend(attestation.findings.iter().cloned());
        return CombinedDecision {
            decision: Decision::Deny,
            reasons,
        };
    }
    if let Some(description) = &attestation.key_description {
        if description.attestation_security_level < policy.min_security_level {
            reasons.push(format!(
                "attestationSecurityLevel {} is below minimum {}",
                description.attestation_security_level.as_str(),
                policy.min_security_level.as_str()
            ));
            return CombinedDecision {
                decision: Decision::Deny,
                reasons,
            };
        }
        if description.attestation_security_level == SecurityLevel::TrustedEnvironment
            && policy.min_security_level == SecurityLevel::TrustedEnvironment
        {
            // TEE is acceptable; StrongBox is preferred but not required.
        }
    }

    match integrity {
        None if policy.require_play_integrity => {
            reasons.push("Play Integrity token is required".into());
            CombinedDecision {
                decision: Decision::Deny,
                reasons,
            }
        }
        None => {
            reasons.push(
                "Play Integrity token omitted; step-up because attestation does not prove app integrity by itself"
                    .into(),
            );
            CombinedDecision {
                decision: Decision::StepUp,
                reasons,
            }
        }
        Some(verdict) => evaluate_integrity(verdict, expected_nonce, expected_package, reasons),
    }
}

fn evaluate_integrity(
    verdict: &IntegrityVerdict,
    expected_nonce: &str,
    expected_package: &str,
    mut reasons: Vec<String>,
) -> CombinedDecision {
    if verdict
        .request_package_name
        .as_deref()
        .is_some_and(|pkg| pkg != expected_package)
    {
        reasons.push("Play Integrity requestPackageName does not match".into());
        return deny(reasons);
    }
    let nonce_ok = verdict.nonce.as_deref() == Some(expected_nonce)
        || verdict.request_hash.as_deref() == Some(expected_nonce);
    if !nonce_ok {
        reasons.push("Play Integrity nonce/requestHash does not match the server nonce".into());
        return deny(reasons);
    }
    match verdict.app_recognition_verdict.as_deref() {
        Some("PLAY_RECOGNIZED") => {}
        Some(other) => {
            reasons.push(format!(
                "appRecognitionVerdict {other} is not PLAY_RECOGNIZED"
            ));
            return deny(reasons);
        }
        None => {
            reasons.push("appRecognitionVerdict is missing".into());
            return deny(reasons);
        }
    }
    let device = &verdict.device_recognition_verdict;
    if device
        .iter()
        .any(|v| v == "MEETS_STRONG_INTEGRITY" || v == "MEETS_DEVICE_INTEGRITY")
    {
        match verdict.app_licensing_verdict.as_deref() {
            Some("LICENSED") | None => CombinedDecision {
                decision: Decision::Allow,
                reasons,
            },
            Some("UNLICENSED") => {
                reasons.push("accountDetails.appLicensingVerdict is UNLICENSED".into());
                CombinedDecision {
                    decision: Decision::StepUp,
                    reasons,
                }
            }
            Some(other) => {
                reasons.push(format!("appLicensingVerdict {other}"));
                CombinedDecision {
                    decision: Decision::StepUp,
                    reasons,
                }
            }
        }
    } else if device.iter().any(|v| v == "MEETS_BASIC_INTEGRITY") {
        reasons.push("deviceRecognitionVerdict only meets MEETS_BASIC_INTEGRITY".into());
        CombinedDecision {
            decision: Decision::StepUp,
            reasons,
        }
    } else {
        reasons.push("deviceRecognitionVerdict does not meet device integrity".into());
        deny(reasons)
    }
}

fn deny(reasons: Vec<String>) -> CombinedDecision {
    CombinedDecision {
        decision: Decision::Deny,
        reasons,
    }
}
