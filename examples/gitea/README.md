# Reading a private repository issue in Gitea

Gitea Community 28.4.0 (`v28.4.0`, commit `0b5dfde`) is an independently maintained, MIT-licensed application. A single instance hosts multiple organizations, and each organization assigns repository access through teams and unit permissions. The official release binary includes SQLite, so the fixture can run a real instance with a fresh database and no external database service. [Pinned release](https://github.com/go-gitea/gitea/releases/tag/v28.4.0) · [License at the pin](https://github.com/go-gitea/gitea/blob/v28.4.0/LICENSE) · [Binary installation](https://docs.gitea.com/installation/install-from-binary/)

## Expected access

The workflow is opening issue #1 in the private `fixture-org/fixture-repo` repository through `GET /api/v1/repos/fixture-org/fixture-repo/issues/1`. Gitea puts the organization creator on its Owners team. A general team receives only its configured unit permissions for its assigned repositories, and viewing issues requires Issues read access. At this release, the issue handler returns HTTP 404 when the account lacks the required unit permission. [Gitea permissions](https://docs.gitea.com/usage/access-control/permissions/) · [Pinned issue handler](https://github.com/go-gitea/gitea/blob/v28.4.0/routers/api/v1/repo/issue.go#L451-L488) · [Pinned permission check](https://github.com/go-gitea/gitea/blob/v28.4.0/routers/api/v1/repo/issue.go#L923-L935)

| Account | Grant in `fixture-org/fixture-repo` | Expected issue read |
| --- | --- | --- |
| `fixture-owner` | Organization Owners team | Allow |
| `fixture-reader` | `code-readers` general team with Code read on this repository | Deny |

The [policy](policy.json) verifies each login, fixture email, and non-admin status with `/api/v1/user`. Both tokens have `read:user` and `read:issue` scopes. The [fixture](run.py) creates the organization, assigns the repository and the second account to `code-readers`, and checks the configured unit grant. The owner control requires the repository name, issue number, title, and exact issue body. The policy also treats the title and body together as evidence of exposure. [Gitea current-user response](https://github.com/go-gitea/gitea/blob/v28.4.0/routers/api/v1/user/user.go#L117-L129) · [TenantBreak evidence model](../../docs/evidence.md)

## Observed results

On 2026-12-04, the checksum-verified Gitea 28.4.0 Windows AMD64 release ran locally with SQLite. Both identity checks returned HTTP 200 and passed all assertions. The owner control returned HTTP 200 and matched all four issue assertions.

| Account | HTTP | TenantBreak result | Evidence |
| --- | --- | --- | --- |
| `fixture-owner` | 200 | `allowed` | All four issue assertions matched. |
| `fixture-reader` | 404 | `denied` | No issue assertions matched after the owner proved the issue existed. |

The run exited `0`. The control makes the reader’s 404 meaningful because the same route returned the expected issue for the verified owner. The JUnit report records five passing checks covering the two identities, the owner control, and the two probes.

## Run locally or in CI

Use Python 3.10 or later, Git on `PATH`, and the [pinned binary for your platform](https://dl.gitea.com/gitea/28.4.0/). Verify the release asset before extracting or running it. From the repository root, use a fresh report directory each time.

```bash
python -m pip install .
python -m tenantbreak validate examples/gitea/policy.json
python examples/gitea/run.py /path/to/gitea --reports reports/gitea
```

The runner starts Gitea on a temporary loopback port with disposable accounts, tokens, repository storage, and SQLite data. It stops Gitea and removes the temporary state after the run. The [manual GitHub Actions workflow](../../.github/workflows/gitea-case-study.yml) checks the Linux binary archive against a pinned SHA-256, preserves TenantBreak’s exit code, and uploads `access.json` and `access.xml` when generated. Run **Gitea case study** from the Actions tab after the workflow is on the default branch.

## Maintainer review

Check that the `code-readers` grant lacks Issues access and that the policy assertions still identify the seeded issue if Gitea changes its API. Review the first Linux CI run and its JSON and JUnit artifacts. The observed run covers these two roles on one repository issue.
