// SPDX-License-Identifier: Apache-2.0
// Build-only Recovery client/server boundary probe. No transport is started.
#include <cstdio>
#include <string_view>

#include "adb.h"
#include "adb_auth.h"

namespace {

constexpr bool IsReportRequest(std::string_view request) {
    return request == "exec:treeforge-recovery-report";
}

static_assert(IsReportRequest("exec:treeforge-recovery-report"));
static_assert(!IsReportRequest("exec:treeforge-recovery-report extra"));
static_assert(!IsReportRequest("shell:treeforge-recovery-report"));
static_assert(!IsReportRequest(std::string_view("exec:treeforge-recovery-report\0extra",
                                                sizeof("exec:treeforge-recovery-report\0extra") - 1)));

}  // namespace

asocket* daemon_service_to_socket(std::string_view, atransport*) {
    return nullptr;
}

unique_fd daemon_service_to_fd(std::string_view name, atransport*) {
    if (!IsReportRequest(name)) return {};
    // No authenticated session or sealed report is wired in this build.
    return {};
}

int main() {
    auth_required = true;
    socket_access_allowed = false;
    std::fputs("TreeForge Recovery ADB: build-only; transport disabled\n", stderr);
    return 1;
}
