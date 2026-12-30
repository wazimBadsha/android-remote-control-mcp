package com.danielealbano.androidremotecontrolmcp.brand

/**
 * Centralized product identity, maintainer metadata, and upstream attribution constants.
 *
 * Values mirror `brand/brand.config.json` (single source of truth shared with the landing page,
 * documentation portal, and workflow orchestrator). Change product branding here rather than
 * scattering literals across UI screens or services.
 *
 * Licensing note: DroidPilot MCP is a derivative work based on Android Remote Control MCP
 * (copyright 2026-2027 Daniele Salvatore Albano), licensed under GNU GPLv3 or later with the
 * Google Play services section 7 additional permission. See `LICENSE.md` and `NOTICE.md`.
 */
object BrandConfig {
    const val PRODUCT_NAME = "DroidPilot MCP"
    const val SHORT_NAME = "DroidPilot"
    const val USER_AGENT = "droidpilot-mcp"

    // Owner / maintainer (independent modifications and DroidPilot platform)
    const val OWNER_NAME = "Badhusha K"
    const val OWNER_EMAIL = "connectmemba@gmail.com"
    const val OWNER_WEBSITE_URL = "https://badhusha-dev.vercel.app/"
    const val OWNER_GITHUB_PROFILE_URL = "https://github.com/wazimBadsha"
    const val OWNER_LINKEDIN_URL = "https://www.linkedin.com/in/badhushak"
    const val OWNER_X_URL = "https://x.com/badhusha0071"

    // Repository & release links (update when published to the fork repository)
    const val REPO_PATH = "wazimBadsha/droidpilot-mcp"
    const val GITHUB_URL = "https://github.com/$REPO_PATH"
    const val LICENSE_URL = "$GITHUB_URL/blob/main/LICENSE.md"
    const val THIRD_PARTY_LICENSES_URL = "$GITHUB_URL/blob/main/THIRD_PARTY_LICENSES.md"
    const val NOTICE_URL = "$GITHUB_URL/blob/main/NOTICE.md"
    const val ISSUES_URL = "$GITHUB_URL/issues"
    const val RELEASES_API_URL = "https://api.github.com/repos/$REPO_PATH/releases/latest"
    const val RELEASES_PATH_PREFIX = "/$REPO_PATH/releases/"

    // Preserved upstream attribution & infrastructure links
    const val UPSTREAM_NAME = "Android Remote Control MCP"
    const val UPSTREAM_AUTHOR = "Daniele Salvatore Albano"
    const val UPSTREAM_GITHUB_URL = "https://github.com/danielealbano/android-remote-control-mcp"
    const val TUNNEL_STATUS_URL = "https://status.arc-tunnel.io/"
    const val TUNNEL_SERVER_REPOSITORY_URL = "https://github.com/danielealbano/android-remote-control-mcp-tunneld"

    // Third-party data and model attributions
    const val DBIP_URL = "https://db-ip.com"
    const val PRIVACY_MODEL_URL =
        "https://huggingface.co/ai4privacy/llama-ai4privacy-multilingual-categorical-anonymiser-openpii"
}
