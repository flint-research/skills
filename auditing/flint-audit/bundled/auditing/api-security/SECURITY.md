# Security

Use authorized, stable local copies. Inputs are bounded and symlink or traversal paths are rejected. The CLI parses declarations and Python syntax locally. It makes no API requests or external reference fetches and executes no target code.

Keep secrets and production values outside the review workspace. Outputs omit example values, server URLs and source snippets. Route templates, relative source paths and scoped evidence hashes can still reveal implementation details. Review outputs before sharing.

Report vulnerabilities privately through GitHub if private reporting is enabled, or contact the repository owner privately.
