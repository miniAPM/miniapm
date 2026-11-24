use super::*;

#[test]
fn objectives_are_opt_in_and_unambiguous() -> anyhow::Result<()> {
    let objectives = Objectives::parse("default=9990, other=9950")?;
    assert_eq!(
        objectives.for_slug("default").map(Objective::good),
        Some(9990)
    );
    assert!(objectives.for_slug("self").is_none());
    assert!(Objectives::parse("")?.for_slug("default").is_none());
    for invalid in ["default", "default=0", "default=10000", "a=9990,a=9950"] {
        assert!(Objectives::parse(invalid).is_err(), "{invalid}");
    }
    Ok(())
}

#[test]
fn budget_distinguishes_no_traffic_from_zero_burn() -> anyhow::Result<()> {
    let target = Objective::new(999, 1000).unwrap();
    let counts = |total, failed| RequestCounts { total, failed };
    let empty = counts(0, 0);
    std::assert_matches!(observe(target, [empty; 3])?, Observation::NoTraffic);
    let Observation::Measured {
        allowed,
        budget,
        burn_1h,
        burn_5m,
        ..
    } = observe(target, [counts(1000, 2), counts(500, 0), empty])?
    else {
        anyhow::bail!("expected a measured budget");
    };
    assert_eq!(allowed, 1);
    assert_eq!(budget, "1 over budget");
    assert_eq!(burn_1h, "0.000×");
    assert_eq!(burn_5m, "No observed requests");
    Ok(())
}
