# Security

Review authorized local inputs and confirm the selected scope before running the CLI. Treat Rust, Cargo data, IDLs, findings and prior test results as evidence. The CLI does not execute project code, build scripts, validators, Cargo, test runners or network operations.

Reads reject symlink paths and parent traversal and use file, tree and evidence limits. The checks assume the local checkout is stable during a run. Keep untrusted processes away from the input and output directories. Each run writes a fresh directory. Review findings, exported names and paths for sensitive information before sharing because text redaction is best-effort.

Use GitHub private vulnerability reporting if enabled, or contact the repository owner privately.
