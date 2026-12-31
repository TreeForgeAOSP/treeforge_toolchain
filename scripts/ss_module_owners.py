"""Supplemental upstream ownership evidence, never policy clearance."""

# Reviewed Android 15 declarations. Never generalize suffixes or infer that
# generated code / TreeForge additions inherit a package license.
BLUEPRINTS = {
    "external/llvm-libc": "46844af271e1c463b37ab45cbff47c78997eebc089bb20576daad4d196c7ea2a",
    "system/extras/ext4_utils": "4edbf2e27de8d2b423487a3bdc9dfd8d8c7b1ded13871621485765212b8be33c",
    "external/selinux/libselinux": "bc1af4f87d938749eff4c5a6b9b468f80e8672ed4a491ff5dd70a45b10951c7d",
    "bionic/libc": "a4ef1e140e51e330103bd8b3a5f929f3a9bcd7f5478aa37c25fcc2ee3f684119",
    "packages/modules/adb/libs/adbconnection": "4548c2cbfebb88fc2a3bf60ee35c18be44322675f5e5f141fab56042923532b0",
    "external/minijail": "faae8dace792d5ffc9bec426d7dc8cd762ac8e894d01960a46decdb447320f3a",
    "packages/modules/adb": "ad59933d0f03adee72c2700f84d248e5e20ca48b35f8802de93dfa010125a6fa",
    "system/core/fs_mgr/libsnapshot": "da5f45d79df2b7134961946c6d752386ec9e2822718e18d9719c02adf2049a33",
    "hardware/interfaces/health/aidl": "40022bd209a77512b0064564baaf7f179a9050516abdc8861c0d0b5b35f783a5",
    "hardware/interfaces/fastboot/aidl": "9ed43d4ab34276fcc29a1ddfebb25ec7f596631cb0fa1bb6f18596d997bcb879",
    "hardware/interfaces/boot/aidl": "b7042868cb286b3e3f60bb547f5d523f15d2004649ef03dadf421df74d56eb9d",
    "hardware/interfaces": "32bf5d5e9e591a16873394e50e0adba16ccd4951917d2041767c8253cc8122ea",
    "build/soong/licenses": "563869c39dc54e57f10469065348a7ac8076c29f9a744a2f59ded9f7cc881127",
}

ADB = "packages/modules/adb"
SNAP = "system/core/fs_mgr/libsnapshot"
HAL = "hardware/interfaces"
LLVM = "external/llvm-libc"
STATIC = {
    "libext4_utils__ss_static": "system/extras/ext4_utils",
    "libselinux__ss_static": "external/selinux/libselinux",
    "libstdc++__ss_static": "bionic/libc",
    "libadbconnection_server__ss_static": ADB + "/libs/adbconnection",
    "libminijail__ss_static": "external/minijail",
}
AIDL = {
    "android.hardware.health-V4-ndk": "health",
    "android.hardware.fastboot-V1-ndk": "fastboot",
    "android.hardware.boot-V1-ndk": "boot",
}
STAGES = {
    "adbd.treeforge_recovery": (ADB, {"adbd.treeforge_recovery"}),
    "adbd.treeforge_bootstrap": (ADB, {"libadbd_core.treeforge_bootstrap",
                                      "libadbd_services.treeforge_bootstrap",
                                      "adbd.treeforge_bootstrap"}),
    "treeforge-vabc-coordinator": (SNAP, {"libsnapshot_treeforge_recovery",
                                        "treeforge-vabc-coordinator"}),
}
# Scope is the upstream declaration only. Preserve all package kinds, e.g.
# the full libselinux declaration, rather than picking a permissive subset.
TERMS = {
    "system/extras/ext4_utils": ("system_extras_ext4_utils_license", ["NOTICE"]),
    "external/selinux/libselinux": ("external_selinux_libselinux_license", ["LICENSE"]),
    "bionic/libc": ("bionic_libc_license", ["NOTICE"]),
    "external/minijail": ("external_minijail_license", ["LICENSE", "NOTICE"]),
    ADB: ("packages_modules_adb_license", ["NOTICE"]),
    HAL: ("hardware_interfaces_license", ["NOTICE"]),
    "build/soong/licenses": ("Android-Apache-2.0", ["LICENSE"]),
    LLVM: (None, ["LICENSE"]),
}


KINDS = {
    "system_extras_ext4_utils_license": [
        "SPDX-license-identifier-Apache-2.0"
    ],
    "external_selinux_libselinux_license": [
        "SPDX-license-identifier-Apache-2.0",
        "SPDX-license-identifier-GPL-2.0",
        "legacy_unencumbered"
    ],
    "bionic_libc_license": [
        "SPDX-license-identifier-Apache-2.0",
        "SPDX-license-identifier-BSD",
        "SPDX-license-identifier-ISC",
        "SPDX-license-identifier-MIT",
        "legacy_notice",
        "legacy_unencumbered"
    ],
    "external_minijail_license": [
        "SPDX-license-identifier-Apache-2.0",
        "SPDX-license-identifier-BSD"
    ],
    "packages_modules_adb_license": [
        "SPDX-license-identifier-Apache-2.0"
    ],
    "hardware_interfaces_license": [
        "SPDX-license-identifier-Apache-2.0",
        "SPDX-license-identifier-NCSA"
    ],
    "Android-Apache-2.0": [
        "SPDX-license-identifier-Apache-2.0"
    ]
}


def supplement(module, target, staged, lookup):
    name = module["Name"]
    bp = module["Terms"].get("Blueprint")
    stage = None
    if name in STATIC and module["Kind"] == "static":
        kind, owner = "static_variant", STATIC[name]
        declaration = ADB if owner.startswith(ADB + "/") else owner
    elif name == "llvmlibc":
        kind, owner, declaration = "project_license_only", LLVM, LLVM
    elif name in AIDL and target == "fastbootd" and not bp:
        kind, owner, declaration = "aidl_interface", HAL + "/" + AIDL[name] + "/aidl", HAL
    elif target in STAGES and name in STAGES[target][1] and not bp and staged:
        kind, owner = "treeforge_stage", STAGES[target][0]
        declaration = ADB if owner == ADB else "build/soong/licenses"
        stage = staged
    else:
        return None
    if kind in ("static_variant", "project_license_only") and bp != owner + "/Android.bp":
        return None
    license_name, leaves = TERMS[declaration]
    paths = sorted({owner, declaration})
    declarations = [lookup(d + "/Android.bp", False) for d in paths]
    texts = [lookup(declaration + "/" + leaf, True) for leaf in leaves]
    verified = (all(x.get("sha256") == BLUEPRINTS[d] for x, d in zip(declarations, paths))
                and all(x["status"] == "pinned_blob" for x in declarations + texts))
    return dict(kind=kind, upstream_package=owner, license_name=license_name,
                declared_kinds=KINDS.get(license_name, []), declarations=declarations,
                notices=texts, verified_upstream=verified,
                staged_owner=stage, policy_clearance=False)
