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

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class NetworkConflictDetectorTest {

    @Test
    fun givenNoConflicts_whenClassifying_thenReturnsEmptyList() {
        val result = NetworkConflictDetector.classify(
            NetworkFacts(
                isPrivateDnsActive = false,
                privateDnsServerName = null,
                isCaptivePortal = false,
                alwaysOnVpnPackage = "li.mercury.adblocker",
                ownPackageName = "li.mercury.adblocker",
            ),
        )
        assertTrue(result.isEmpty())
    }

    @Test
    fun givenPrivateDnsCaptiveAndForeignVpn_whenClassifying_thenReportsAllThree() {
        val result = NetworkConflictDetector.classify(
            NetworkFacts(
                isPrivateDnsActive = true,
                privateDnsServerName = "dns.example.net",
                isCaptivePortal = true,
                alwaysOnVpnPackage = "com.other.vpn",
                ownPackageName = "li.mercury.adblocker",
            ),
        )
        assertEquals(
            listOf(
                NetworkConflict.PrivateDns("dns.example.net"),
                NetworkConflict.CaptivePortal,
                NetworkConflict.ForeignAlwaysOnVpn("com.other.vpn"),
            ),
            result,
        )
    }

    @Test
    fun givenBlankPrivateDnsHostAndOwnVpn_whenClassifying_thenNormalizesHostAndIgnoresOwnVpn() {
        val result = NetworkConflictDetector.classify(
            NetworkFacts(
                isPrivateDnsActive = true,
                privateDnsServerName = "   ",
                isCaptivePortal = false,
                alwaysOnVpnPackage = "li.mercury.adblocker",
                ownPackageName = "li.mercury.adblocker",
            ),
        )
        assertEquals(listOf(NetworkConflict.PrivateDns(null)), result)
    }
}
