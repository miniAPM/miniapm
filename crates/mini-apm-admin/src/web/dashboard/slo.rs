use std::collections::HashMap;

use anyhow::Context as _;
use budget_machines::{Counts, Ledger, Objective, Standing};
use mini_apm::DbPool;
use mini_apm::models::span::{self, RequestCounts};
use mini_apm::time::Stamp;

#[cfg(test)]
mod tests;

const ENV: &str = "MINI_APM_AVAILABILITY_SLOS";
const BASIS_POINTS: u32 = 10_000;

#[derive(Default)]
pub struct Objectives(HashMap<String, Objective>);

impl Objectives {
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        match std::env::var(ENV) {
            Ok(value) => Self::parse(&value).with_context(|| format!("Invalid {ENV}")),
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("Invalid {ENV}")),
        }
    }

    pub(crate) fn parse(value: &str) -> anyhow::Result<Self> {
        let mut objectives = HashMap::new();
        if !value.trim().is_empty() {
            for item in value.split(',') {
                let (slug, target) = item
                    .split_once('=')
                    .context("expected project=basis_points")?;
                let slug = slug.trim();
                anyhow::ensure!(!slug.is_empty(), "project slug must not be empty");
                let good = target.trim().parse()?;
                let objective = Objective::new(good, BASIS_POINTS)
                    .filter(|_| good > 0)
                    .context("target must be 1–9999 basis points")?;
                anyhow::ensure!(
                    objectives.insert(slug.into(), objective).is_none(),
                    "duplicate project slug: {slug}"
                );
            }
        }
        Ok(Self(objectives))
    }

    pub(super) fn for_slug(&self, slug: &str) -> Option<Objective> {
        self.0.get(slug).copied()
    }
}

pub struct Slo {
    pub target: f64,
    pub observed: Observation,
}

#[derive(Debug)]
pub enum Observation {
    Unavailable,
    NoTraffic,
    Measured {
        requests: u64,
        failed: u64,
        allowed: u64,
        availability: f64,
        budget: String,
        burn_1h: String,
        burn_5m: String,
    },
}

impl Slo {
    pub(super) async fn load(pool: &DbPool, project_id: i64, objective: Objective) -> Self {
        let observed = match span::availability_counts(pool, project_id, Stamp::now())
            .await
            .and_then(|windows| observe(objective, windows))
        {
            Ok(observed) => observed,
            Err(error) => {
                tracing::error!(project_id, "Failed to load availability SLO: {error:#}");
                Observation::Unavailable
            }
        };
        Self {
            target: f64::from(objective.good()) / 100.0,
            observed,
        }
    }
}

fn observe(
    objective: Objective,
    [day, hour, recent]: [RequestCounts; 3],
) -> anyhow::Result<Observation> {
    let counts = |window: RequestCounts| {
        window
            .total
            .checked_sub(window.failed)
            .and_then(|good| Counts::new(good, window.total))
            .context("failed requests exceed total requests")
    };
    let day = counts(day)?;
    let mut ledger = Ledger::new(objective, 0);
    ledger.replace(0, day)?;
    let account = ledger.account();
    let budget = match account.standing() {
        Standing::NoData => return Ok(Observation::NoTraffic),
        Standing::Within { remaining } => format!("{remaining} remaining"),
        Standing::Exhausted { overspent } => format!("{overspent} over budget"),
    };
    let burn = |window| -> anyhow::Result<String> {
        Ok(objective.burn_milli(counts(window)?).map_or_else(
            || "No observed requests".into(),
            |milli| format!("{}.{:03}×", milli / 1000, milli % 1000),
        ))
    };
    Ok(Observation::Measured {
        requests: day.total(),
        failed: day.bad(),
        allowed: account.allowance(),
        availability: day.good() as f64 / day.total() as f64 * 100.0,
        budget,
        burn_1h: burn(hour)?,
        burn_5m: burn(recent)?,
    })
}
