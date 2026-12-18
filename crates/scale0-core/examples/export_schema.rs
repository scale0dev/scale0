use scale0_core::StackConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let json = StackConfig::json_schema_pretty()?;
    println!("{json}");
    Ok(())
}
