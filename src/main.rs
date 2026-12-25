use clap::{Parser, Subcommand};
use sepcheck50::{
    inspect_wasm_interface, render_inspection, render_spec_catalog, OutputFormat, Sep50Profile,
};
use std::{
    error::Error,
    fs,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about = "SEP-50 Soroban NFT conformance suite")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the static interface of a compiled WASM artifact.
    #[command(
        after_help = "Exit status: 0 for a valid interface, 1 for an invalid interface, 2 for usage or I/O errors. Contract behavior is not executed."
    )]
    Inspect {
        /// Path to a compiled contract.
        #[arg(long, value_name = "FILE")]
        wasm: PathBuf,
        /// Report format (text, json, markdown).
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
    /// Display the canonical SEP-50 specification and requirement catalog.
    Spec {
        /// Limit the catalog to core, burnable, enumerable, or royalties.
        #[arg(long, value_parser = parse_profile)]
        profile: Option<Sep50Profile>,
        /// Report format (text, json, markdown).
        #[arg(long, default_value = "text")]
        format: OutputFormat,
    },
}

fn parse_profile(value: &str) -> Result<Sep50Profile, String> {
    Sep50Profile::ALL
        .iter()
        .copied()
        .find(|profile| profile.as_str() == value)
        .ok_or_else(|| {
            format!("unknown profile '{value}' (expected core, burnable, enumerable, or royalties)")
        })
}

fn execute(command: Command) -> Result<ExitCode, Box<dyn Error>> {
    let (report, status) = match command {
        Command::Inspect { wasm, format } => {
            let bytes = fs::read(&wasm).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("could not read {}: {error}", wasm.display()),
                )
            })?;
            let inspection = inspect_wasm_interface(&bytes);
            let report = render_inspection(&inspection, Some(&wasm.to_string_lossy()), format)?;
            let status = if inspection.is_core_compliant() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
            (report, status)
        }
        Command::Spec { profile, format } => {
            (render_spec_catalog(profile, format)?, ExitCode::SUCCESS)
        }
    };

    let mut stdout = io::stdout().lock();
    stdout.write_all(report.as_bytes())?;
    if !report.ends_with('\n') {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()?;
    Ok(status)
}

fn main() -> ExitCode {
    match execute(Cli::parse().command) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}
