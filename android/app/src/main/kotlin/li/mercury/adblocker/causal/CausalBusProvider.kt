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

package li.mercury.adblocker.causal

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import li.mercury.adblocker.core.data.repository.AppsRepository
import org.json.JSONArray
import org.json.JSONObject

/**
 * Strictly read-only, signature-protected ContentProvider exposing safe per-app
 * filtering status and pinned-certificate counts for Read-Only Causal Bus v1.
 * Leaks no hostnames, URLs, or request logs.
 */
class CausalBusProvider : ContentProvider() {

    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface CausalBusEntryPoint {
        fun appsRepository(): AppsRepository
    }

    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        if (method != METHOD_QUERY_V1) return null
        val appContext = context?.applicationContext ?: return null
        val targetPkg = arg?.trim().orEmpty()
        val nowMs = System.currentTimeMillis()
        val clues = JSONArray()

        if (targetPkg.isNotEmpty()) {
            val appsRepo = runCatching {
                EntryPointAccessors.fromApplication(appContext, CausalBusEntryPoint::class.java)
                    .appsRepository()
            }.getOrNull()

            if (appsRepo != null) {
                val entry = runCatching {
                    runBlocking { withTimeoutOrNull(1_500L) { appsRepo.app(targetPkg) } }
                }.getOrNull()
                val filter = entry?.filter
                if (entry != null && entry.isFiltered && filter != null) {
                    addClue(clues, "ADB_FILTERED", "info", "Фильтрация ADBlocker включена", 0L)
                    filter.pausedUntil?.let { until ->
                        addClue(
                            clues,
                            "ADB_APP_PAUSED",
                            "warn",
                            "Фильтрация приложения на паузе",
                            until.toEpochMilli(),
                        )
                    }
                    if (filter.mimicEnabled) {
                        addClue(clues, "ADB_MIMIC_ENABLED", "info", "Включена мимикрия ответов", 0L)
                    }
                    if (filter.quicAllowed) {
                        addClue(clues, "ADB_QUIC_ALLOWED", "info", "Для приложения разрешён QUIC (UDP 443)", 0L)
                    }
                    if (!filter.httpsEnabled) {
                        addClue(clues, "ADB_HTTPS_OFF", "info", "HTTPS-фильтрация для приложения выключена", 0L)
                    }
                }

                val pinned = runCatching {
                    runBlocking { withTimeoutOrNull(1_500L) { appsRepo.pinned(targetPkg) } }
                }.getOrNull().orEmpty()
                if (pinned.isNotEmpty()) {
                    val latestMs = pinned.maxOfOrNull { it.since.toEpochMilli() } ?: 0L
                    addClue(
                        clues,
                        "ADB_PINNED_CERT",
                        "warn",
                        "Отклонено сертификатов доменов: ${pinned.size}",
                        latestMs,
                    )
                }
            }
        }

        return runCatching {
            val root = JSONObject()
                .put("schema", SCHEMA_V1)
                .put("source", SOURCE)
                .put("package", targetPkg.take(128))
                .put("generatedAtMs", nowMs)
                .put("clues", clues)
            Bundle().apply { putString(EXTRA_JSON, root.toString()) }
        }.getOrNull()
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException("Read-only provider")

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = throw UnsupportedOperationException("Read-only provider")

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = throw UnsupportedOperationException("Read-only provider")

    private fun addClue(arr: JSONArray, code: String, severity: String, summary: String, tsMs: Long) {
        arr.put(
            JSONObject()
                .put("code", code)
                .put("severity", severity)
                .put("summary", summary.take(200))
                .put("tsMs", tsMs.coerceAtLeast(0L)),
        )
    }

    private companion object {
        const val METHOD_QUERY_V1 = "causal.v1.query"
        const val EXTRA_JSON = "json"
        const val SCHEMA_V1 = 1
        const val SOURCE = "adblocker"
    }
}
