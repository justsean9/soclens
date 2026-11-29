# SignPath Foundation Setup Guide for SOCLens

SOCLens uses [SignPath Foundation](https://signpath.org/) for free Authenticode signing of the Windows `SOCLens.exe` executable inside `soclens-v<version>-app-win_amd64.zip`.

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## 1. Prerequisites (Public Repository State)
- Ensure `SECURITY.md` (with the **Windows Code Signing Policy** section) and `.github/workflows/release.yml` (with the gated `sign-windows-app` job) are merged on `main`.
- Ensure repository license (`AGPL-3.0-only` in `LICENSE`) and public issue/PR governance remain active.

## 2. SignPath Foundation Onboarding
1. Apply at <https://signpath.org/apply> pointing to `https://github.com/justsean9/soclens` and `https://github.com/justsean9/soclens/blob/main/SECURITY.md#windows-code-signing-policy`.
2. After approval, install the **SignPath GitHub App** on `justsean9/soclens` so SignPath can verify GitHub Actions workflow runs and download `app-win_amd64-unsigned`.
3. In the SignPath portal:
   - Create project slug: `soclens`
   - Create signing policy slug: `release-signing` (linked to the SignPath Foundation certificate and requiring Approver sign-off)
   - Upload or configure the **Artifact Configuration** using [`artifact-configuration.xml`](artifact-configuration.xml) so SignPath unpacks the GitHub Actions artifact ZIP, opens `soclens-v*-app-win_amd64.zip`, signs **only** `SOCLens/SOCLens.exe` (never third-party DLLs in `SOCLens/_internal/`), and re-archives the ZIP cleanly.

## 3. GitHub Repository Secrets & Variables
In **Settings → Secrets and variables → Actions** on `justsean9/soclens`:

| Kind | Name | Value |
| --- | --- | --- |
| Secret | `SIGNPATH_API_TOKEN` | API token for the SignPath CI submitter account |
| Variable | `SIGNPATH_ORGANIZATION_ID` | SignPath Organization GUID (required by `sign-windows-app`) |
| Variable | `SIGNPATH_PROJECT_SLUG` | Optional override (default: `soclens`) |
| Variable | `SIGNPATH_RELEASE_POLICY_SLUG` | Optional override (default: `release-signing`) |
| Variable | `SIGNPATH_ARTIFACT_CONFIG_SLUG` | Optional override for non-default Artifact Configuration slug |

Every tagged release requires `sign-windows-app` to complete and validate `Get-AuthenticodeSignature` (`Status == Valid`) before `publish-release` executes.
