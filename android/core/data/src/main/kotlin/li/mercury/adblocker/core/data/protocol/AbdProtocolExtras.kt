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

package li.mercury.adblocker.core.data.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import li.mercury.adblocker.core.model.AppIdentity
import li.mercury.adblocker.core.model.ProxyConfig
import li.mercury.adblocker.core.model.ProxyMode
import li.mercury.adblocker.core.model.TemporaryChange
import li.mercury.adblocker.core.model.TemporaryEntry
import li.mercury.adblocker.core.model.TemporaryIssue
import li.mercury.adblocker.core.model.TemporaryMode
import li.mercury.adblocker.core.model.TemporaryState
import li.mercury.adblocker.core.model.UserscriptSummary

@Serializable
private class UserscriptDto(
    val id: String,
    val name: String,
    val version: String? = null,
    val description: String? = null,
    val enabled: Boolean = true,
    @SerialName("run_at") val runAt: String = "document-end",
    @SerialName("match_count") val matchCount: Int = 0,
    val bytes: Int = 0,
)

private fun UserscriptDto.toSummary() = UserscriptSummary(
    id = id,
    name = name,
    version = version,
    description = description,
    enabled = enabled,
    runAt = runAt,
    matchCount = matchCount,
    bytes = bytes,
)

fun parseUserscripts(text: String): List<UserscriptSummary> = reading("userscripts") {
    json.decodeFromString<List<UserscriptDto>>(text).map(UserscriptDto::toSummary)
}

fun parseUserscript(text: String): UserscriptSummary = reading("userscript") {
    json.decodeFromString<UserscriptDto>(text).toSummary()
}

@Serializable
private class ProxyConfigDto(
    val mode: String = "off",
    val host: String? = null,
    val port: Int = 0,
    val username: String? = null,
    @SerialName("has_password") val hasPassword: Boolean = false,
    val bypass: List<String> = emptyList(),
    @SerialName("udp_direct_fallback") val udpDirectFallback: Boolean = false,
)

fun parseProxyConfig(text: String): ProxyConfig = reading("proxy config") {
    val dto = json.decodeFromString<ProxyConfigDto>(text)
    ProxyConfig(
        mode = when (dto.mode) {
            "socks5" -> ProxyMode.Socks5
            "http" -> ProxyMode.Http
            else -> ProxyMode.Off
        },
        host = dto.host,
        port = dto.port,
        username = dto.username,
        hasPassword = dto.hasPassword,
        bypass = dto.bypass,
        udpDirectFallback = dto.udpDirectFallback,
    )
}

@Serializable
private class TemporaryCommandDto(
    val action: String,
    val app: String? = null,
    val host: String? = null,
    val mode: String? = null,
    val address: String? = null,
    val minutes: Int? = null,
    val id: String? = null,
)

private val temporaryModes = mapOf(
    "allow_host" to TemporaryMode.AllowHost,
    "allow_path" to TemporaryMode.AllowPath,
    "skip_https" to TemporaryMode.SkipHttps,
)

internal fun encodeTemporary(change: TemporaryChange): String = json.encodeToString(
    when (change) {
        TemporaryChange.List -> TemporaryCommandDto("list")

        is TemporaryChange.Revoke -> TemporaryCommandDto("revoke", id = change.id)

        is TemporaryChange.Grant -> TemporaryCommandDto(
            "grant",
            change.app.key,
            change.host,
            temporaryModes.entries.first { it.value == change.mode }.key,
            change.address,
            change.minutes,
        )
    },
)

@Serializable
private class TemporaryStateDto(val entries: List<TemporaryEntryDto>, val issue: String?)

@Serializable
private class TemporaryEntryDto(
    val id: String,
    val app: String,
    val host: String,
    val mode: String,
    val address: String?,
    @SerialName("remaining_ms") val remainingMs: Long,
)

internal fun parseTemporary(text: String): TemporaryState = reading("temporary") {
    val dto = json.decodeFromString<TemporaryStateDto>(text)
    val issue = when (dto.issue) {
        null -> null
        "inactive" -> TemporaryIssue.Inactive
        "full" -> TemporaryIssue.Full
        "conflict" -> TemporaryIssue.Conflict
        else -> throw IllegalArgumentException()
    }
    val entries = dto.entries.map {
        val mode = requireNotNull(temporaryModes[it.mode])
        require((mode == TemporaryMode.AllowPath) == (it.address != null))
        require(it.remainingMs in 1..3_600_000L && it.id.matches(Regex("[0-9a-f]{32}")))
        TemporaryEntry(it.id, AppIdentity.fromKey(it.app), it.host, mode, it.address, it.remainingMs)
    }
    TemporaryState(entries, issue)
}
