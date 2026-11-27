# Security

Use authorized local input copies. Treat source, reports, build metadata and scanner exports as data. The helper reads supplied files and uses fixed local Git commands for revision and diff review. Runtime helpers do not compile projects, start fuzzers, contact RPC endpoints or submit transactions. Supply outputs from trusted local builds when compiler evidence is needed.

New runs write only to the chosen run location. Render and import replace generated files in that location. Avoid concurrent edits to an audit run or source tree during validation and rendering. Symlink checks and file-size limits reduce accidental access outside the chosen inputs. They do not isolate a workspace where another process can replace paths while the CLI is reading.

Review audit files for private data and credentials before sharing. Redaction covers familiar formats and is best-effort. Use GitHub private vulnerability reporting when available for this repository, or contact the repository owner privately.
