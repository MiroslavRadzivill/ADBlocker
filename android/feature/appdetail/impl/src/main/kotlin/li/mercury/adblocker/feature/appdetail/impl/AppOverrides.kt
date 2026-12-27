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

package li.mercury.adblocker.feature.appdetail.impl

import androidx.compose.foundation.layout.size
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import li.mercury.adblocker.core.designsystem.icon.AdbIcons
import li.mercury.adblocker.core.model.CertificateOption
import li.mercury.adblocker.core.model.FilteredApp
import li.mercury.adblocker.core.ui.CertificateItem
import li.mercury.adblocker.core.ui.SectionHeader
import li.mercury.adblocker.core.ui.SegmentedGroup
import li.mercury.adblocker.core.ui.SegmentedToggleItem

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
internal fun AppOverrides(
    filter: FilteredApp,
    certificate: CertificateOption?,
    onHttpsChange: (Boolean) -> Unit,
    onCosmeticChange: (Boolean) -> Unit,
    onQuicChange: (Boolean) -> Unit,
    onMimicChange: (Boolean) -> Unit,
    onCertificateChange: (Boolean) -> Unit,
) {
    SectionHeader(stringResource(R.string.feature_appdetail_filtering_options))
    val count = if (certificate == null) 4 else 5
    SegmentedGroup(count) { index ->
        when (index) {
            0 -> OverrideRow(
                index = 0,
                count = count,
                title = R.string.feature_appdetail_https_filtering,
                summary = R.string.feature_appdetail_https_filtering_text,
                checked = filter.httpsEnabled,
                onChange = onHttpsChange,
            )

            1 -> OverrideRow(
                index = 1,
                count = count,
                title = R.string.feature_appdetail_cosmetic,
                summary = R.string.feature_appdetail_cosmetic_text,
                checked = filter.cosmeticEnabled,
                onChange = onCosmeticChange,
            )

            2 -> OverrideRow(
                index = 2,
                count = count,
                title = R.string.feature_appdetail_quic,
                summary = R.string.feature_appdetail_quic_text,
                checked = filter.quicAllowed,
                onChange = onQuicChange,
            )

            3 -> OverrideRow(
                index = 3,
                count = count,
                title = R.string.feature_appdetail_mimic,
                summary = R.string.feature_appdetail_mimic_text,
                checked = filter.mimicEnabled,
                onChange = onMimicChange,
            )

            else -> certificate?.let { CertificateItem(index, count, it, onCertificateChange) }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun OverrideRow(
    index: Int,
    count: Int,
    title: Int,
    summary: Int,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    SegmentedToggleItem(
        index = index,
        count = count,
        headline = stringResource(title),
        checked = checked,
        onCheckedChange = onChange,
        supporting = { Text(stringResource(summary)) },
        trailing = {
            Switch(
                checked = checked,
                onCheckedChange = null,
                thumbContent = if (checked) {
                    { Icon(AdbIcons.Check, contentDescription = null, Modifier.size(SwitchDefaults.IconSize)) }
                } else {
                    null
                },
            )
        },
    )
}
