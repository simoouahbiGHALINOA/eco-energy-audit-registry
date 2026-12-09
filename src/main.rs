use eco_energy_audit_registry::{AuditRegistry, MeterReading, digest_hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut registry = AuditRegistry::new();
    registry.append(MeterReading {
        meter_id: "building-a/main".into(),
        observed_at_unix: 1_700_000_000,
        cumulative_wh: 42_500,
    })?;
    registry.append(MeterReading {
        meter_id: "building-a/main".into(),
        observed_at_unix: 1_700_003_600,
        cumulative_wh: 43_100,
    })?;
    registry.verify()?;

    let latest = registry.events().last().expect("demo appended readings");
    println!(
        "Verified {} meter events; latest SHA-256: {}",
        registry.events().len(),
        digest_hex(&latest.digest)
    );
    Ok(())
}
