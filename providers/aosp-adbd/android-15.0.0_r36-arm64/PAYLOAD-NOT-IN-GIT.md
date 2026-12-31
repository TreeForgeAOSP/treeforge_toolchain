# Binary payload policy

Provider: `aosp-adbd`
Release: `android-15.0.0_r36-arm64`

Revision 2 archive payload (relative to payload/):

    apex/com.android.adbd.apex

The standalone APEX is pinned by manifest.json files[0].sha256. Its Android
install target is not its archive path. A standalone match does not prove
any relationship to the historical compressed container below.

Historical CAPEX reference (not the revision 2 archive payload):

    rootfs/system/apex/com.android.adbd.capex

Accepted SHA-256:

    77999007b945dcf69d87f2f23c56276d7f3e7dbc9f5b0d5bc940c72daa3302f4

The compiled payload is intentionally not copied into the ordinary
source/publication tree.

Published payloads will be generated from the pinned source and build
recipe and distributed as immutable GitHub Release assets.

TreeForge will download the exact provider release, verify its archive
identity, verify all internal payload identities, and cache it for use.
