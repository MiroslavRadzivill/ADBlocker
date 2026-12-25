/*
 * Copyright (C) 2026 Mercury Li
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package li.mercury.adblocker.feature.overview.impl

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings

internal data class NetworkFacts(
    val isPrivateDnsActive: Boolean,
    val privateDnsServerName: String?,
    val isCaptivePortal: Boolean,
    val alwaysOnVpnPackage: String?,
    val ownPackageName: String,
)

internal sealed interface NetworkConflict {
    data class PrivateDns(val serverName: String?) : NetworkConflict

    data object CaptivePortal : NetworkConflict

    data class ForeignAlwaysOnVpn(val packageName: String) : NetworkConflict
}

/**
 * Pure classifier and on-open reader for network configurations that can bypass
 * or interfere with filtering. Performs zero background polling or wake locks.
 */
internal object NetworkConflictDetector {

    fun classify(facts: NetworkFacts): List<NetworkConflict> = buildList {
        if (facts.isPrivateDnsActive) {
            add(NetworkConflict.PrivateDns(facts.privateDnsServerName?.trim()?.takeIf { it.isNotEmpty() }))
        }
        if (facts.isCaptivePortal) {
            add(NetworkConflict.CaptivePortal)
        }
        val vpnPkg = facts.alwaysOnVpnPackage?.trim().orEmpty()
        if (vpnPkg.isNotEmpty() && vpnPkg != facts.ownPackageName) {
            add(NetworkConflict.ForeignAlwaysOnVpn(vpnPkg))
        }
    }

    fun inspect(context: Context): List<NetworkConflict> {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val network = cm?.activeNetwork
        val linkProps = network?.let { runCatching { cm.getLinkProperties(it) }.getOrNull() }
        val caps = network?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        val alwaysOnVpn = runCatching {
            Settings.Secure.getString(context.contentResolver, "always_on_vpn_app")
        }.getOrNull()
        return classify(
            NetworkFacts(
                isPrivateDnsActive = linkProps?.isPrivateDnsActive == true,
                privateDnsServerName = linkProps?.privateDnsServerName,
                isCaptivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true,
                alwaysOnVpnPackage = alwaysOnVpn,
                ownPackageName = context.packageName,
            ),
        )
    }
}
