package com.rustedkeyboard.tetherguard.data.api.dto

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Mirrors `guard_policy::Severity` (PascalCase wire strings: `"Low"`, `"Medium"`, `"High"`, `"Critical"`).
 */
@Serializable
enum class Severity {
    @SerialName("Low")
    Low,

    @SerialName("Medium")
    Medium,

    @SerialName("High")
    High,

    @SerialName("Critical")
    Critical,
}

/**
 * Mirrors `guard_policy::OsFamily` (`"windows"`, `"linux"`, `"mac_os"`, plus defensive `"macos"` alias).
 */
@Serializable(with = OsFamilySerializer::class)
enum class OsFamily(val wireValue: String) {
    Windows("windows"),
    Linux("linux"),
    MacOs("mac_os");

    companion object {
        fun fromWireLossy(raw: String): OsFamily = when (raw.trim().lowercase()) {
            "windows", "win" -> Windows
            "linux" -> Linux
            "mac_os", "macos", "darwin", "mac" -> MacOs
            else -> throw IllegalArgumentException("Unknown OsFamily wire value: '$raw'")
        }
    }
}

object OsFamilySerializer : KSerializer<OsFamily> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("OsFamily", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: OsFamily) {
        encoder.encodeString(value.wireValue)
    }

    override fun deserialize(decoder: Decoder): OsFamily {
        return OsFamily.fromWireLossy(decoder.decodeString())
    }
}

/**
 * Mirrors `guard_policy::UnassignedAccountMode`.
 */
@Serializable
enum class UnassignedAccountMode {
    @SerialName("notify_only")
    NotifyOnly,

    @SerialName("monitor_only")
    MonitorOnly,

    @SerialName("block")
    Block,
}

/**
 * Mirrors `guard_policy::BindingSource`.
 */
@Serializable
enum class BindingSource {
    @SerialName("manual")
    Manual,

    @SerialName("auto_match")
    AutoMatch,
}

/**
 * Mirrors `guard_policy::UpstreamDnsProtocol`.
 */
@Serializable
enum class UpstreamDnsProtocol {
    @SerialName("doh")
    Doh,

    @SerialName("dot")
    Dot,

    @SerialName("udp")
    Udp,
}

/**
 * Mirrors `guard_policy::DnsSinkholeMode`.
 */
@Serializable
enum class DnsSinkholeMode {
    @SerialName("zero_ip")
    ZeroIp,

    @SerialName("nx_domain")
    NxDomain,
}

/**
 * Mirrors `tether_core::DesktopCodec`.
 */
@Serializable
enum class DesktopCodec {
    @SerialName("auto")
    Auto,

    @SerialName("jpeg_tiles")
    JpegTiles,

    @SerialName("h264")
    H264,
}

/**
 * Mirrors `guard_server::error::ServerError` HTTP JSON error payload.
 */
@Serializable
data class ApiErrorBody(
    val error: String,
    val code: String,
)
