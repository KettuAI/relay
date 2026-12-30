# Contributing to Kettu Relay

[简体中文](./CONTRIBUTING.zh-CN.md)

Thanks for helping improve Kettu Relay.

## How to contribute

Starting with v0.2, this repository welcomes community pull requests alongside bug reports and feature ideas. [How pull requests are reviewed](#how-pull-requests-are-reviewed) says what each one needs to merge.

- **Bugs and ideas**: open an [issue](https://github.com/KettuAI/relay/issues) in any language.
- **Security problems**: follow [SECURITY.md](./SECURITY.md); never post them in a public issue or pull request.
- **Code of conduct**: all community spaces follow the [KettuAI Code of Conduct](https://github.com/KettuAI/.github/blob/main/CODE_OF_CONDUCT.md).

### What pull requests are welcome

- **Small fixes (up to 100 non-test changed lines) and documentation**: welcome directly, linked to an issue when one exists.
- **Anything larger, and every new feature, UI change, architecture change, or new dependency**: **open or join an issue first** and write the code once the issue is labeled `ready`, `good first issue`, or `help wanted`. Pull requests without an approved issue do not pass the checks unless approved by a maintainer, and unsolicited refactors may be closed.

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
6. **Review and merge**: CI runs from forks start once the maintainer allows them. After the review described [below](#how-pull-requests-are-reviewed), the pull request is squash-merged into `dev`. New commits are reviewed again.

### Review requirements (mandatory for community PRs)

To make end-to-end review fast and actionable, every pull request must include:

1. **UI changes — Before & After comparison required**: attach clear **Before and After screenshots** (or a short screen recording), covering both light and dark themes where applicable. Pull requests that change UI without Before/After visual comparison cannot be reviewed.
2. **Logic or behavior changes — explain how it works**: clearly describe the root cause or goal, **how the change is implemented**, key edge cases, and **how you verified the end-to-end result**.

### How pull requests are reviewed

1. **Automatic checks**: the CLA, the target branch and title, the description, the linked issue, and CI.
2. **Two reviews that agree**: each one reads the whole change, and one approval is never enough. For now both are automated reviews run by the project; reviewers from the community take this over as they join. Fix or answer each comment.
3. **Who decides**:
   - **Workflows, dependencies, signing and updates, permissions, remote access, and licenses** are also approved by the maintainer (`@Amigoer`).
   - **Everything else**, such as a bug fix or an approved feature, merges once both reviews agree and CI is green.

A pull request merges only when the CLA is signed, every check is green, and every review conversation is resolved. Pull requests merge into `dev`; only the maintainer merges into `main` and releases.

- **At most 5 open pull requests per person** in this repository. Finish or close one before opening the next.
- **14 days without an answer** to a review closes the pull request. You can reopen it when you are ready to go on.
- **Becoming a reviewer**: after about 10 good merged pull requests the maintainer may invite you. A reviewer's approval counts as one of the two reviews, except on their own pull requests, and a new commit needs new approvals.

### AI-assisted contributions

Coding assistants are welcome, provided that:

- You personally read, understand, and test every line of your diff before opening a pull request.
- Unverified, noisy, or bulk-generated pull requests that ignore repository conventions will be closed.
- Keep commit messages, PR descriptions, and code comments concise, factual, and free of tool-generated attribution trailers.

### Licensing, dependencies, and trademarks

- **License & CLA**: this repository is licensed under [AGPL-3.0](./LICENSE). Contributors retain copyright to their work and grant the rights described in the [KettuAI CLA](https://github.com/KettuAI/.github/blob/main/CLA.md).
- **Third-party code & dependencies**: never add a third-party dependency without maintainer approval in an issue first. Only permissive commercial-compatible licenses (MIT, Apache-2.0, BSD, ISC) are accepted for new dependencies or adapted code; never copy GPL/AGPL or unlicensed code from external projects.
- **Trademarks**: the Kettu name, logo, and official brand assets belong to KettuAI. Redistributed or modified builds must not impersonate official Kettu releases.
