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

package li.mercury.adblocker.feature.filters.impl

import li.mercury.adblocker.core.model.FilterList
import org.junit.Test
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertNull

class PresetsSectionTest {
    private val now: Instant = Instant.parse("2026-12-22T12:00:00Z")

    private fun list(
        enabled: Boolean = true,
        rules: Int? = 100,
        updated: Instant? = now,
        error: String? = null,
        loaded: Boolean? = true,
    ) = FilterList("https://lists.example/ads.txt", enabled, null, rules, updated, error, loaded = loaded)

    @Test
    fun givenHealthyOrOffLists_whenChecked_thenNothingNeedsAttention() {
        assertNull(attentionReason(list(), now))
        assertNull(attentionReason(list(enabled = false, error = "failed"), now))
    }

    @Test
    fun givenBrokenLists_whenChecked_thenTheReasonIsNamed() {
        assertEquals(AttentionReason.Error, attentionReason(list(error = "failed"), now))
        assertEquals(AttentionReason.Pending, attentionReason(list(rules = null, updated = null, loaded = null), now))
        assertEquals(AttentionReason.Empty, attentionReason(list(rules = 0), now))
        assertEquals(AttentionReason.NotLoaded, attentionReason(list(loaded = false), now))
        assertEquals(
            AttentionReason.Stale,
            attentionReason(list(updated = now.minusSeconds(8 * 86_400)), now),
        )
    }
}
