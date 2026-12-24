# Hosted Robolectric SDK preparation

The Android unit suite uses Robolectric 4.11.1. On the audited PR head,
31 classes use RobolectricTestRunner: 22 explicitly request SDK 33 and
nine use the manifest targetSdk 34. There is no alternate SDK override.
The version-specific DefaultSdkProvider uses instrumented revision i4:
- org.robolectric:android-all-instrumented:13-robolectric-9030017-i4
- org.robolectric:android-all-instrumented:14-robolectric-10818077-i4

The checked-in TSV pins each official Maven Central JAR's exact byte
length and SHA-512 digest (from the official HTTPS .jar.sha512 sidecar,
2026-12-24). The preparation script verifies every restored artifact
before use. Missing files are fetched only from repo.maven.apache.org
over HTTPS, with bounded transient retries; validated staging files
are atomically published without overwrite. Any existing or completed
download with a deterministic size/hash mismatch fails immediately. Do
not disable verification or switch to an untrusted mirror. A corrupted
immutable cache key must be reviewed/removed or deliberately bumped.

The dedicated cache key fingerprints the explicit Robolectric version,
pin manifest and preparation script, not unrelated app version bumps.
The regular Gradle cache remains unchanged. Hosted CI passes the verified
directory to Test JVMs using the opt-in Gradle property
mounvixRobolectricSdkDir; normal local and self-hosted runs keep their
existing resolver behavior. The full unit/lint/debug build command is
unchanged apart from this test-only property. Test XML is retained on
failure for precise diagnosis.

When test SDK annotations, target SDK or Robolectric version change, review
the provider mapping and update the coordinate allowlist and manifest with
authentic size/checksum metadata together. A missing required SDK fails
rather than falling back to an unpinned test-time download.

Primary source: https://github.com/robolectric/robolectric/blob/robolectric-4.11.1/robolectric/src/main/java/org/robolectric/plugins/DefaultSdkProvider.java
Local dependency directory: https://github.com/robolectric/robolectric/blob/robolectric-4.11.1/robolectric/src/main/java/org/robolectric/plugins/LegacyDependencyResolver.java

The shell fixture tests positive and negative verification using tiny
synthetic files, including a bad restored cache detected before any
network access. Actual cold/warm SDK acquisition and full test execution
must be verified on hosted CI; a local metadata check or shell fixture
does not establish that result.
