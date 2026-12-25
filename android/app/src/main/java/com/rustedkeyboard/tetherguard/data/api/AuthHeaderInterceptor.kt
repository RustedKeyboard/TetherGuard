package com.rustedkeyboard.tetherguard.data.api

import okhttp3.Interceptor
import okhttp3.Response

/**
 * Injects `Authorization: Bearer <token>` on authenticated `/api/v1/` requests without
 * ever logging credentials or leaking tokens onto public bootstrap/pairing endpoints.
 */
class AuthHeaderInterceptor(
    private val tokenProvider: () -> String?,
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        if (original.header(HEADER_AUTHORIZATION) != null) {
            return chain.proceed(original)
        }
        val path = original.url.encodedPath
        if (PUBLIC_PATH_SUFFIXES.any { suffix -> path == suffix || path.endsWith(suffix) }) {
            return chain.proceed(original)
        }
        val token = tokenProvider()?.trim()?.takeIf { it.isNotEmpty() }
            ?: return chain.proceed(original)

        val authed = original.newBuilder()
            .header(HEADER_AUTHORIZATION, "Bearer $token")
            .build()
        return chain.proceed(authed)
    }

    companion object {
        private const val HEADER_AUTHORIZATION = "Authorization"
        private val PUBLIC_PATH_SUFFIXES = setOf(
            "/api/v1/health",
            "/api/v1/auth/setup",
            "/api/v1/auth/login",
            "/api/v1/auth/pair",
            "/api/v1/auth/pairing/redeem",
        )
    }
}
