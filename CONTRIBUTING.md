# Contributing to duckdb-ext-common

Thank you for helping with duckdb-ext-common. Bug reports, questions and pull requests are welcome.

## Before you start

- **Open an issue first** for anything larger than a small fix - a feature, a change in behaviour, a new contract -
  so we agree on the approach before you write the code. A small fix (a typo, a clear bug with its test) can go
  straight to a pull request.
- Read [the charter](specs/001-charter/spec.md) first: it is the rule book. A contract belongs to the extension
  that produces it, any change to a contract's layout bumps its `CONTRACT_VERSION`, and `hooks/` and the modules
  change only through a spec here (`specs/`, see [specs/README.md](specs/README.md)). A change that spans
  repositories is specced on both sides.
- Every change lands with tests; the code follows duckdb's conventions (`clang-format` 11.0.1 with the repository's
  `.clang-format`). [CLAUDE.md](CLAUDE.md) has the commands.

## Developer Certificate of Origin

duckdb-ext-common is licensed under the MIT License ([LICENSE](LICENSE)), and contributions come in under the same
licence. We ask for no contributor licence agreement; instead each commit is signed off: a `Signed-off-by:` line in
a commit's message certifies the [Developer Certificate of Origin 1.1](DCO) for that commit - in short, that you
wrote the change or otherwise have the right to submit it under the project's open source licence, and that the
record of it is public. This summary is not the certificate: read the [DCO](DCO), it is short.

Sign off each commit with `-s`; git adds the line from your `user.name` and `user.email`:

```sh
git commit -s -m "Fix the thing"
# the message ends with:
# Signed-off-by: Jane Doe <jane@example.com>
```

Forgot it? Sign off what you have and push again:

```sh
git commit --amend -s --no-edit       # the last commit
git rebase --signoff HEAD~3           # the last three commits (the check's message names the exact base)
git push --force-with-lease
```

A check on every pull request (`.github/workflows/dco.yml`) names each commit without a sign-off. Pull requests by
the maintainer and by bots are not checked.
