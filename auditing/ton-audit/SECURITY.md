# Security

Use stable, authorized local input copies. Review source, build artifacts and evidence as data. The CLI reads bounded files and does not invoke compilers, run contracts or tests, open an RPC connection, or submit transactions.

Reads reject traversal and symlink paths. These checks assume other processes cannot swap files during a run. Review exports for sensitive material before sharing. Text redaction is best-effort.

Report vulnerabilities privately through GitHub if private reporting is enabled, or contact the repository owner.
