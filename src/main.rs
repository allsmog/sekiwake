use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match sekiwake::interface::run_cli().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
