use super::*;

#[test]
fn validates_budget_bounds() {
    for rate in [f64::NAN, f64::INFINITY, 0.0, -1.0, 1e-10, 1e10] {
        assert!(AdmissionConfig::new(rate, 1, 1).is_err());
    }
    assert!(AdmissionConfig::new(1.0, 0, 1).is_err());
    assert!(AdmissionConfig::new(1.0, 1_000_001, 1).is_err());
    assert!(AdmissionConfig::new(1.0, 1, 0).is_err());
    assert!(AdmissionConfig::new(1.0, 1, 65_537).is_err());
}

#[test]
fn transport_refusals_are_retryable() {
    for (delay, expected) in [(0, "1"), (100, "1"), (1_010, "2")] {
        let response = refusal(Transport::Http, Refusal::Rate(Duration::from_millis(delay)));
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], expected);
    }
    let response = refusal(Transport::Grpc, Refusal::Rate(Duration::from_millis(500)));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["grpc-status"], "14");
    assert_eq!(response.headers()["content-type"], "application/grpc");
}
