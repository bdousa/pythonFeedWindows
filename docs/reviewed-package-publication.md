# Publishing the reviewed package files

The feed targets Python 3.13 on Windows x64. Security vetting downloads and
installs packages on that runtime; its normal PyPI acquisition can contain both
wheels and source distributions. For example, semantic-link-labs 0.18.1 requires
semantic-link-sempy (wheel-only), whose dependencies include PySpark (source-only).
Requiring the entire graph to be wheels, then requiring the entire graph to be
sources, cannot acquire that combination.

Publication now reuses the successful scan's staged files instead of asking pip
to resolve the package again after approval:

1. Failed download/install commands stop acquisition, even if partial files exist.
2. The scan records the exact installed root version and a SHA256/size inventory
   of its staged distribution files, bound to the workflow run and package name.
3. After successful review/report generation, the files and inventory are uploaded
   together to an attempt-specific artifact. Its immutable numeric ID is a scan
   job output, so a publication retry selects the same reviewed artifact.
4. Publication requires a successful security job and the existing automatic or
   manual approval decision. It downloads that exact artifact, checks identity,
   the complete file set, and checksums, and replaces `latest` with the reviewed
   exact version before generating a release or manifest update.
5. Publication does not invoke pip or package build hooks. Verification runs before
   publication credentials are supplied. Release, manifest, KB0027176 sync, and
   ServiceNow closure remain in their existing order.

The normal artifact retention policy applies. Missing, expired, changed, or
wrong-run assets fail closed; publication must not silently re-download them.
Custom HTTPS wheel acquisition and its supplied SHA256 check still happen during
security vetting, before those files can be retained for publication.

## Recovering an older failed run

Older runs did not retain their distribution files. Their report artifact alone
cannot supply the new reviewed-assets inventory, and retrying an old job does not
load updated workflow code. Once this change is reviewed and deployed, start a
new validation for the exact package/version, preserving the validated intake
context for any ServiceNow request. Obtain any required approval again. Do not
bypass the gate or update the KB manually to work around an acquisition failure.

Local tests use inert wheel/archive fixtures and do not install third-party code,
publish a release, dispatch a workflow, or write to ServiceNow. A real Windows
Actions validation remains necessary before claiming end-to-end recovery.