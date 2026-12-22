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

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import li.mercury.adblocker.core.designsystem.icon.AdbIcons
import li.mercury.adblocker.core.model.DoctorCheck
import li.mercury.adblocker.core.model.FilterList
import li.mercury.adblocker.core.model.ListPreset
import li.mercury.adblocker.core.model.ReadState
import li.mercury.adblocker.core.ui.SectionHeader
import li.mercury.adblocker.core.ui.SegmentedGroup
import li.mercury.adblocker.core.ui.SegmentedItem
import li.mercury.adblocker.core.ui.formatCount
import java.time.Instant

/**
 * The opt-in presets: an honest preview first, and nothing changes until
 * the user confirms applying one. Own subscriptions are never touched.
 */
@Composable
internal fun PresetsSection(state: FiltersUiState, onApply: (ListPreset) -> Unit, modifier: Modifier = Modifier) {
    var confirming by remember { mutableStateOf<ListPreset?>(null) }
    Column(modifier) {
        SectionHeader(stringResource(R.string.feature_filters_presets_header))
        when (val presets = state.presets) {
            ReadState.Pending -> Unit

            is ReadState.Unavailable -> Text(
                stringResource(R.string.feature_filters_presets_unavailable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp),
            )

            is ReadState.Available -> {
                Text(
                    stringResource(R.string.feature_filters_presets_supporting),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
                SegmentedGroup(presets.value.size) { index ->
                    val preset = presets.value[index]
                    SegmentedItem(
                        index = index,
                        count = presets.value.size,
                        headline = presetTitle(preset),
                        supporting = { Text(presetSupporting(preset)) },
                        leading = { Icon(AdbIcons.Tune, contentDescription = null, Modifier.size(20.dp)) },
                        trailing = {
                            Text(
                                stringResource(
                                    if (state.applyingPreset == preset.name) {
                                        R.string.feature_filters_preset_applying
                                    } else {
                                        R.string.feature_filters_preset_apply
                                    },
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        },
                        onClick = if (state.applyingPreset == null) {
                            { confirming = preset }
                        } else {
                            null
                        },
                    )
                }
            }
        }
    }
    confirming?.let { preset ->
        AlertDialog(
            onDismissRequest = { confirming = null },
            title = { Text(stringResource(R.string.feature_filters_preset_apply_title, presetTitle(preset))) },
            text = { Text(stringResource(R.string.feature_filters_preset_apply_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirming = null
                    onApply(preset)
                }) { Text(stringResource(R.string.feature_filters_preset_apply)) }
            },
            dismissButton = {
                TextButton(onClick = { confirming = null }) { Text(stringResource(R.string.feature_filters_cancel)) }
            },
        )
    }
}

@Composable
private fun presetTitle(preset: ListPreset): String = stringResource(
    when (preset.name) {
        "light" -> R.string.feature_filters_preset_light
        "balanced" -> R.string.feature_filters_preset_balanced
        "strict" -> R.string.feature_filters_preset_strict
        else -> return preset.name
    },
)

@Composable
private fun presetSupporting(preset: ListPreset): String {
    val summary = when (preset.name) {
        "light" -> stringResource(R.string.feature_filters_preset_light_summary)
        "balanced" -> stringResource(R.string.feature_filters_preset_balanced_summary)
        "strict" -> stringResource(R.string.feature_filters_preset_strict_summary)
        else -> preset.summary
    }
    val preview = pluralStringResource(
        R.plurals.feature_filters_preset_preview,
        preset.lists,
        preset.lists,
        formatCount(preset.knownRules),
    )
    val unknown = if (preset.unknownLists > 0) {
        " · " + pluralStringResource(R.plurals.feature_filters_preset_unknown, preset.unknownLists, preset.unknownLists)
    } else {
        ""
    }
    return "$summary\n$preview$unknown"
}

/** The local self-test, run only when the user asks, worded in the app's language. */
@Composable
internal fun DoctorSection(state: FiltersUiState, onRun: () -> Unit, modifier: Modifier = Modifier) {
    Column(modifier) {
        SectionHeader(stringResource(R.string.feature_filters_doctor_header))
        Text(
            stringResource(R.string.feature_filters_doctor_supporting),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        FilledTonalButton(
            onClick = onRun,
            enabled = state.doctor != ReadState.Pending,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        ) {
            Icon(AdbIcons.CheckCircle, contentDescription = null, Modifier.size(18.dp))
            Text(
                stringResource(
                    if (state.doctor == ReadState.Pending) {
                        R.string.feature_filters_doctor_running
                    } else {
                        R.string.feature_filters_doctor_run
                    },
                ),
                modifier = Modifier.padding(start = 8.dp),
            )
        }
        when (val doctor = state.doctor) {
            null, ReadState.Pending -> Unit

            is ReadState.Unavailable -> Text(
                stringResource(R.string.feature_filters_doctor_unavailable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )

            is ReadState.Available -> SegmentedGroup(doctor.value.size) { index ->
                val check = doctor.value[index]
                SegmentedItem(
                    index = index,
                    count = doctor.value.size,
                    headline = doctorText(check),
                    headlineLines = 2,
                    leading = {
                        Icon(
                            if (check.ok) AdbIcons.CheckCircle else AdbIcons.Warning,
                            contentDescription = null,
                            Modifier.size(20.dp),
                            tint = if (check.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        )
                    },
                )
            }
        }
    }
}

@Composable
private fun doctorText(check: DoctorCheck): String = when (check.name) {
    "daemon" -> stringResource(
        if (check.ok) R.string.feature_filters_doctor_daemon_ok else R.string.feature_filters_doctor_daemon_fail,
    )

    "lists" -> if ((check.enabled ?: 0) == 0) {
        stringResource(R.string.feature_filters_doctor_lists_none)
    } else {
        stringResource(R.string.feature_filters_doctor_lists, check.enabled ?: 0, check.errors ?: 0)
    }

    "lists-fresh" -> if (check.ok) {
        stringResource(R.string.feature_filters_doctor_fresh_ok)
    } else {
        pluralStringResource(R.plurals.feature_filters_doctor_fresh_fail, check.stale ?: 0, check.stale ?: 0)
    }

    "pauses" -> stringResource(
        if (check.ok) R.string.feature_filters_doctor_pauses_ok else R.string.feature_filters_doctor_pauses_fail,
    )

    else -> check.detail
}

/** Why an enabled list contributes nothing or is going stale, from metadata already on screen. */
internal enum class AttentionReason { Error, Pending, Empty, NotLoaded, Stale }

internal fun attentionReason(list: FilterList, now: Instant): AttentionReason? = when {
    !list.enabled -> null
    list.error != null -> AttentionReason.Error
    list.awaitsFirstDownload -> AttentionReason.Pending
    list.rules == 0 -> AttentionReason.Empty
    list.loaded == false -> AttentionReason.NotLoaded
    list.updated?.isBefore(now.minusSeconds(7 * 86_400)) == true -> AttentionReason.Stale
    else -> null
}

/**
 * Enabled lists that need attention. There are no per-list hit counts in
 * the statistics (they are per app), so this uses list health only and
 * adds no load.
 */
@Composable
internal fun AttentionSection(state: FiltersUiState, onOpenList: (FilterList) -> Unit, modifier: Modifier = Modifier) {
    val now = remember { Instant.now() }
    val attention = state.lists.mapNotNull { list -> attentionReason(list, now)?.let { list to it } }
    if (attention.isEmpty()) return
    Column(modifier) {
        SectionHeader(stringResource(R.string.feature_filters_attention_header), trailing = attention.size.toString())
        SegmentedGroup(attention.size) { index ->
            val (list, reason) = attention[index]
            SegmentedItem(
                index = index,
                count = attention.size,
                headline = listTitle(list),
                supporting = {
                    Text(
                        stringResource(
                            when (reason) {
                                AttentionReason.Error -> R.string.feature_filters_attention_error
                                AttentionReason.Pending -> R.string.feature_filters_attention_pending
                                AttentionReason.Empty -> R.string.feature_filters_attention_empty
                                AttentionReason.NotLoaded -> R.string.feature_filters_attention_not_loaded
                                AttentionReason.Stale -> R.string.feature_filters_attention_stale
                            },
                        ),
                    )
                },
                leading = {
                    Icon(
                        AdbIcons.Warning,
                        contentDescription = null,
                        Modifier.size(20.dp),
                        tint = MaterialTheme.colorScheme.error,
                    )
                },
                trailing = { Icon(AdbIcons.ChevronRight, contentDescription = null) },
                onClick = { onOpenList(list) },
            )
        }
    }
}

/**
 * The breakage assistant: halves the enabled lists, asks whether the app
 * works now, and restores the original selection on cancel. Every step
 * is the user's explicit answer; nothing runs in the background.
 */
@Composable
internal fun BisectSection(state: FiltersUiState, actions: FiltersActions, modifier: Modifier = Modifier) {
    var app by remember { mutableStateOf("") }
    Column(modifier) {
        SectionHeader(stringResource(R.string.feature_filters_bisect_header))
        Text(
            stringResource(R.string.feature_filters_bisect_supporting),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
        when (val bisect = state.bisect) {
            ReadState.Pending -> Unit

            is ReadState.Unavailable -> Text(
                stringResource(R.string.feature_filters_bisect_unavailable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )

            is ReadState.Available -> {
                val search = bisect.value
                when (search.phase) {
                    "testing" -> {
                        Text(
                            stringResource(
                                R.string.feature_filters_bisect_step,
                                search.step,
                                search.disabledNow.size,
                                search.candidates.size,
                            ),
                            style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                        )
                        Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                            FilledTonalButton(onClick = { actions.bisectAnswer(true) }, enabled = !state.bisectBusy) {
                                Text(stringResource(R.string.feature_filters_bisect_works))
                            }
                            TextButton(onClick = { actions.bisectAnswer(false) }, enabled = !state.bisectBusy) {
                                Text(stringResource(R.string.feature_filters_bisect_broken))
                            }
                            TextButton(onClick = actions.bisectCancel, enabled = !state.bisectBusy) {
                                Text(stringResource(R.string.feature_filters_cancel))
                            }
                        }
                    }

                    "found" -> {
                        val culprit = state.lists.firstOrNull { it.url == search.culprit }
                        Text(
                            stringResource(
                                R.string.feature_filters_bisect_found,
                                culprit?.let { listTitle(it) } ?: search.culprit.orEmpty(),
                            ),
                            style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                        )
                        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                            FilledTonalButton(onClick = { actions.bisectResolve("disable") }, enabled = !state.bisectBusy) {
                                Text(stringResource(R.string.feature_filters_bisect_disable))
                            }
                            if (search.app != null) {
                                TextButton(onClick = { actions.bisectResolve("exclude") }, enabled = !state.bisectBusy) {
                                    Text(stringResource(R.string.feature_filters_bisect_exclude))
                                }
                            }
                            TextButton(onClick = { actions.bisectResolve("keep") }, enabled = !state.bisectBusy) {
                                Text(stringResource(R.string.feature_filters_bisect_keep))
                            }
                        }
                    }

                    else -> {
                        if (search.phase == "none") {
                            Text(
                                stringResource(R.string.feature_filters_bisect_none),
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                            )
                        }
                        OutlinedTextField(
                            value = app,
                            onValueChange = { app = it.trim() },
                            label = { Text(stringResource(R.string.feature_filters_bisect_app_hint)) },
                            singleLine = true,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp).fillMaxWidth(),
                        )
                        FilledTonalButton(
                            onClick = { actions.bisectStart(app.ifBlank { null }) },
                            enabled = !state.bisectBusy,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                        ) {
                            Text(stringResource(R.string.feature_filters_bisect_start))
                        }
                    }
                }
            }
        }
    }
}
