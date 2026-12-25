package com.rustedkeyboard.tetherguard.data.api

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json

/**
 * Shared JSON serializer configured to match `crates/guard-server` Axum/serde wire payloads
 * while remaining forward-compatible with new server fields.
 */
@OptIn(ExperimentalSerializationApi::class)
val GuardJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
    coerceInputValues = true
}
