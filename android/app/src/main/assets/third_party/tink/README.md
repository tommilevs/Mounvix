# Tink draft attribution evidence

This is a **partial, disabled-feature attribution bundle**, not an APK-wide
SBOM or completed compliance review. It contains exact license texts and a
version-bound manifest for the known dependency delta, including relocated
protobuf and the explicit JCIP CC-BY-2.5 source notices within JSR305.

The existing project LICENSE and NOTICE are not replaced. Source code is not
vendored. No release automation, dependency resolution, provider enrollment,
or production activation is changed.

Before any release containing this dependency, capture the effective
`releaseRuntimeClasspath`, identify actual packaged and embedded components
(including transitive Kotlin variants/JetBrains annotations and pre-existing
dependencies), independently verify artifact and metadata provenance, determine
all applicable source notices/licensing, review compatibility, and verify that
the signed APK includes the complete readable notices and exact license assets.
Package the same completed notices as release companion documentation.
Do not treat local cache hashes as authoritative checksum validation. No APK
was built or inspected by this patch.

The Creative Commons license text is the pinned SPDX license-list representation
of CC-BY-2.5; its canonical legal code is linked in the manifest. The JSR305
RI BSD text is copied from the exact pinned original repository mirror.
