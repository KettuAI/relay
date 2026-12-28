# Contributing to Kettu Relay

[简体中文](./CONTRIBUTING.zh-CN.md)

Thanks for helping improve Kettu Relay.

## How to contribute

Starting with v0.2, this repository welcomes community pull requests alongside bug reports and feature ideas. Every pull request is reviewed and approved by the maintainer (`@Amigoer`) before merge.

- **Bugs and ideas**: open an [issue](https://github.com/KettuAI/relay/issues) in any language.
- **Security problems**: follow [SECURITY.md](./SECURITY.md); never post them in a public issue or pull request.
- **Code of conduct**: all community spaces follow the [KettuAI Code of Conduct](https://github.com/KettuAI/.github/blob/main/CODE_OF_CONDUCT.md).

### What pull requests are welcome

- **Small fixes (up to 50 changed lines) and documentation**: welcome directly, linked to an issue when one exists.
- **Anything larger, and every new feature, UI change, architecture change, or new dependency**: **open or join an issue first** and write the code once the issue is labeled `ready`, `good first issue`, or `help wanted`. Pull requests without an approved issue do not pass the checks, and unsolicited refactors may be closed.

### Pull request workflow

1. Fork this repository and branch from **`dev`** (never from `main`).
2. Keep changes focused on one issue.
3. Run local checks before marking the PR ready for review:

   ```bash
   gofmt -l .
   go vet ./...
   go test -race ./...
   ```

   If dependencies change, also refresh `THIRD_PARTY_NOTICES.txt` via `scripts/notices.sh`.
4. Open a pull request targeting **`dev`** (never `main`; `main` only receives release promotions from `dev`). Use an English Conventional Commits 1.0.0 PR title (e.g. `fix: handle empty payload gracefully`).
5. **Sign the CLA**: every author of the pull request must sign the [KettuAI Contributor License Agreement (CLA)](https://github.com/KettuAI/.github/blob/main/CLA.md) before it can merge. Read it, then post this exact sentence as a comment on your pull request: `I have read the CLA Document and I hereby sign the CLA`. Once per repository is enough until a new version of the CLA is published.
6. **Maintainer review**: external fork CI runs after maintainer approval, and every pull request requires approval from `@Amigoer` plus green required checks before squash merge into `dev`. Pushing new commits after approval dismisses the previous approval for re-review.

### Review requirements (mandatory for community PRs)

All community and third-party pull requests must be reviewed and approved by `@Amigoer` before merging into `dev` or `main`. To make end-to-end review fast and actionable, every pull request must include:

1. **UI changes — Before & After comparison required**: attach clear **Before and After screenshots** (or a short screen recording), covering both light and dark themes where applicable. Pull requests that change UI without Before/After visual comparison cannot be reviewed.
2. **Logic or behavior changes — explain how it works**: clearly describe the root cause or goal, **how the change is implemented**, key edge cases, and **how you verified the end-to-end result**.

### How pull requests are reviewed

1. **Automatic checks**: the CLA, the target branch and title, the description, the linked issue, and CI. Runs from forks start once the maintainer allows them.
2. **First review**: an automated review comments on the change. Fix or answer each comment; it does not decide whether the pull request merges.
3. **Approval**: one approval from the maintainer (`@Amigoer`). Reviews by other community members are welcome and help the decision, but do not count as the approval. Workflows, dependencies, signing and updates, permissions, remote access, and licenses are always approved by the maintainer.

A pull request merges when the CLA is signed, every check is green, every review conversation is resolved, and it is approved.

- **At most 5 open pull requests per person** in this repository. Finish or close one before opening the next.
- **14 days without an answer** to a review closes the pull request. You can reopen it when you are ready to go on.
- **Becoming a reviewer**: after about 10 good merged pull requests you may be invited to help triage issues and review. People who do that reliably over time may be given the right to approve.

### AI-assisted contributions

Coding assistants are welcome, provided that:

- You personally read, understand, and test every line of your diff before opening a pull request.
- Unverified, noisy, or bulk-generated pull requests that ignore repository conventions will be closed.
- Keep commit messages, PR descriptions, and code comments concise, factual, and free of tool-generated attribution trailers.

### Licensing, dependencies, and trademarks

- **License & CLA**: this repository is licensed under [AGPL-3.0](./LICENSE). Contributors retain copyright to their work and grant the rights described in the [KettuAI CLA](https://github.com/KettuAI/.github/blob/main/CLA.md).
- **Third-party code & dependencies**: never add a third-party dependency without maintainer approval in an issue first. Only permissive commercial-compatible licenses (MIT, Apache-2.0, BSD, ISC) are accepted for new dependencies or adapted code; never copy GPL/AGPL or unlicensed code from external projects.
- **Trademarks**: the Kettu name, logo, and official brand assets belong to KettuAI. Redistributed or modified builds must not impersonate official Kettu releases.
