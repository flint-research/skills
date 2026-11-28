# Security

Use authorized, sanitized local design files. Review exports can contain internal component identifiers, trust relationships, decision criteria and relative source paths. Source text is read to verify mapped line ranges and stays out of the generated reports.

The CLI reads explicit design and diagram arguments, plus relative files declared in source mappings. Set the source root to the directory you intend to review. Keep inputs in a stable reviewer-controlled directory. The CLI rejects symlinks, path traversal, ambiguous JSON keys and nonregular input files. It uses bounded reads and creates a private directory for each run.

Diagrams are treated as inert text. No renderer, remote references or design contents execute. Report issues privately to the repository owner or through GitHub private vulnerability reporting where available.
