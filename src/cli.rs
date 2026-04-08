use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "safe-run",
    version,
    about = "Execute untrusted repo commands in a guarded environment",
    long_about = "safe-run executes commands from untrusted repositories in a guarded environment \
with behavioral monitoring (sensitive files, suspicious execution, network activity, persistence)."
)]
pub struct Cli {
    #[arg(long, help = "Detect and run the most likely install command")]
    pub install: bool,
    #[arg(long, help = "Detect and run the most likely start command")]
    pub start: bool,
    #[arg(long, global = true, help = "Structured JSON output")]
    pub json: bool,
    #[arg(long, global = true, help = "Show detailed output")]
    pub verbose: bool,
    #[arg(
        long,
        global = true,
        default_value_t = 180,
        help = "Timeout in seconds"
    )]
    pub timeout: u64,
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = BackendArg::Auto,
        help = "Monitoring backend: auto, strace, ebpf"
    )]
    pub backend: BackendArg,
    #[arg(long, global = true, help = "Reduce human output to the minimum")]
    pub quiet: bool,
    #[arg(
        value_name = "COMMAND",
        num_args = 0..,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        help = "Command to run (implicit run mode)"
    )]
    pub default_command: Vec<String>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Execute a command in protected mode
    Run(RunArgs),
    /// Statically inspect the project without running it
    Inspect(InspectArgs),
    /// Check local prerequisites and provide setup guidance
    Doctor(DoctorArgs),
}

#[derive(Args, Debug)]
pub struct RunArgs {
    #[arg(
        value_name = "COMMAND",
        num_args = 1..,
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub command: Vec<String>,
}

#[derive(Args, Debug, Default)]
pub struct InspectArgs {}

#[derive(Args, Debug, Default)]
pub struct DoctorArgs {}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BackendArg {
    Auto,
    Strace,
    Ebpf,
}
