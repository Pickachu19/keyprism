# Migration from the prototype

The Tkinter prototype and its ciphertext/decoy format are intentionally not
compatible with `keyprism`. Decrypt any data you still need in a trusted,
isolated environment, then create a new container through the library API.

The original repository committed files named:

- `rsa_private.pem`
- `rsa_public.pem`
- `secret.key`
- `crypto_log.txt`

Treat every historical copy and every secret they protected as compromised.
Deleting the current working-tree files is not sufficient because Git history
retains old objects.

Before publishing, make a protected backup, rotate affected secrets, and purge
the paths from every branch and tag with `git filter-repo` or BFG. For example,
after installing `git-filter-repo`:

```console
git filter-repo --invert-paths \
  --path rsa_private.pem \
  --path rsa_public.pem \
  --path secret.key \
  --path crypto_log.txt
```

Force-pushing rewritten history affects every clone and must be coordinated by
the repository owner. After rewriting, run a full-history gitleaks scan and
verify the named blobs are absent before reserving or publishing the package.

This rebuild reuses none of the prototype's cryptographic code or file format.
