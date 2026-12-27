# Stage the CM7 beta prerelease

The **Stage reviewed beta release** workflow is manual and creates a draft
prerelease. It does not build, modify, execute, or install native payloads.
The stable release and tags are not deleted.

Current candidate: `v1.4.29-fix1-beta.1-cm7` (versionCode 383), pinned source
commit `d718638318cf7cb275e8c5f9b145fc5d621a7857` in PR #2.

## Prerequisites

- A trusted, successful build run in this repository for that exact source
  commit, with a nonexpired artifact containing only the already signed
  `app-release.apk` at the archive root.
- The independent APK SHA-256, reviewed asset manifest, signing continuity,
  and device validation. The workflow checks the certificate SHA-256 against
  the installed stable app's supplied diagnostic report. It requires the
  exact package ID, version code, and version name.
- GitHub Actions permission to create releases. No personal access token,
  signing key, or password is required by this staging workflow.

The existing beta branch's release gate remains intact; this workflow does
not replace a trusted build or waive those requirements.

## Stage the draft

In GitHub Actions, choose **Stage reviewed beta release**, choose the
default branch, and select **Run workflow**. Supply the trusted build run
ID, artifact ID and independently reviewed SHA-256, and confirm review.

If all checks pass, the draft prerelease contains the APK and its SHA-256
file. The maintainer must review the resulting draft and publish it
explicitly in Releases. Do not publish without device validation. The
workflow does not overwrite an existing release or touch the stable release.
