# Security

Use sanitized, authorized, stable local copies. Terraform JSON can contain plaintext values even where the original Terraform display marks them sensitive. Restrict input access and remove data the review does not need. The CLI rejects symlinks, parent traversal, duplicate JSON keys, and nonregular files. Run it under an ordinary account in a directory controlled by the reviewer.

The CLI reads only explicit file arguments. It makes no network requests, evaluates no templates, loads no providers, and executes no input content. It writes a new private run directory under the selected output parent. Each input is capped at 2 MiB and 2,000 resource declarations. Statement and evidence caps are documented in the [adapter reference](references/formats.md).

Outputs use fixed control labels, input-relative locations, and hashes. Hashes are stable pseudonyms. Predictable resource identities or policy selectors may be guessable, and evidence locations and control states disclose structure. Review outputs before sharing. The CLI's stdout reports the local run path.

Report issues privately to the repository owner or through GitHub private vulnerability reporting where available.
