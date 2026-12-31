# Security

Review stable local copies you are authorized to inspect. The CLI reads bounded files and does not invoke Move compilers, install dependencies, run tests, open RPC connections, or submit transactions. Manifest URLs and filesystem dependency targets are not followed.

Input checks reject symlinks and path traversal. They assume other processes cannot change paths during the audit. Each run creates a new output directory. Review exported source labels, findings and evidence for sensitive content before sharing.

Report vulnerabilities through GitHub private reporting if enabled, or contact the repository owner privately.
