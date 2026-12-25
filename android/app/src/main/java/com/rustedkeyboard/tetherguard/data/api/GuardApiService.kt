package com.rustedkeyboard.tetherguard.data.api

import com.rustedkeyboard.tetherguard.data.api.dto.AccountsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AckAlertResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AlertsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AuditResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AuthMeResponse
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountRequest
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountResponse
import com.rustedkeyboard.tetherguard.data.api.dto.DeleteSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.HealthResponse
import com.rustedkeyboard.tetherguard.data.api.dto.KidsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.MachinesResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OfflineTotpResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OkResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PushUpdateRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PushUpdateResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.RegisterPushTokenRequest
import com.rustedkeyboard.tetherguard.data.api.dto.RegisterPushTokenResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalResponse
import com.rustedkeyboard.tetherguard.data.api.dto.RevokeSessionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.SessionsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.SnapshotsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.UnbindAccountRequest
import com.rustedkeyboard.tetherguard.data.api.dto.UnbindAccountResponse
import com.rustedkeyboard.tetherguard.data.api.dto.UnregisterPushTokenResponse
import com.rustedkeyboard.tetherguard.data.api.dto.UpdatesResponse
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.PUT
import retrofit2.http.Path
import retrofit2.http.Query

/**
 * Retrofit contract matching the live `/api/v1/` handlers in `crates/guard-server/src/api.rs`.
 */
interface GuardApiService {
    @GET("/api/v1/health")
    suspend fun health(): HealthResponse

    @POST("/api/v1/auth/pair")
    suspend fun redeemPairing(@Body request: PairRedeemRequest): PairRedeemResponse

    @POST("/api/v1/auth/logout")
    suspend fun logout(): OkResponse

    @GET("/api/v1/auth/me")
    suspend fun authMe(): AuthMeResponse

    @GET("/api/v1/auth/sessions")
    suspend fun listSessions(): SessionsResponse

    @POST("/api/v1/auth/sessions/{tokenSha256}/revoke")
    suspend fun revokeSession(@Path("tokenSha256") tokenSha256: String): RevokeSessionResponse

    @POST("/api/v1/auth/push-token")
    suspend fun registerPushToken(@Body request: RegisterPushTokenRequest): RegisterPushTokenResponse

    @DELETE("/api/v1/auth/push-token")
    suspend fun unregisterPushToken(): UnregisterPushTokenResponse

    @GET("/api/v1/overview")
    suspend fun getOverview(): OverviewResponse

    @GET("/api/v1/kids")
    suspend fun getKids(): KidsResponse

    @POST("/api/v1/kids/{profileId}/actions")
    suspend fun postKidAction(
        @Path("profileId") profileId: String,
        @Body request: ActionRequest,
    ): ActionResponse

    @GET("/api/v1/approvals")
    suspend fun getApprovals(@Query("limit") limit: Int = 100): ApprovalsResponse

    @POST("/api/v1/approvals/{id}/resolve")
    suspend fun resolveApproval(
        @Path("id") id: Long,
        @Body request: ResolveApprovalRequest,
    ): ResolveApprovalResponse

    @GET("/api/v1/alerts")
    suspend fun getAlerts(@Query("limit") limit: Int = 100): AlertsResponse

    @POST("/api/v1/alerts/{id}/ack")
    suspend fun ackAlert(@Path("id") id: Long): AckAlertResponse

    @GET("/api/v1/snapshots")
    suspend fun getSnapshots(): SnapshotsResponse

    @GET("/api/v1/snapshots/{alertId}/image")
    suspend fun getSnapshotImage(@Path("alertId") alertId: String): Response<ResponseBody>

    @POST("/api/v1/snapshots/{alertId}/pin")
    suspend fun pinSnapshot(
        @Path("alertId") alertId: String,
        @Body request: PinSnapshotRequest,
    ): PinSnapshotResponse

    @DELETE("/api/v1/snapshots/{alertId}")
    suspend fun deleteSnapshot(@Path("alertId") alertId: String): DeleteSnapshotResponse

    @GET("/api/v1/accounts")
    suspend fun getAccounts(
        @Query("machine_id") machineId: String? = null,
        @Query("unassigned") unassigned: Boolean? = null,
    ): AccountsResponse

    @POST("/api/v1/accounts/bind")
    suspend fun bindAccount(@Body request: BindAccountRequest): BindAccountResponse

    @POST("/api/v1/accounts/unbind")
    suspend fun unbindAccount(@Body request: UnbindAccountRequest): UnbindAccountResponse

    @GET("/api/v1/policy")
    suspend fun getPolicy(): PolicyResponse

    @PUT("/api/v1/policy")
    suspend fun putPolicy(@Body request: PutPolicyRequest): PutPolicyResponse

    @GET("/api/v1/machines")
    suspend fun getMachines(): MachinesResponse

    @GET("/api/v1/updates")
    suspend fun getUpdates(): UpdatesResponse

    @POST("/api/v1/updates/{version}/push")
    suspend fun pushUpdate(
        @Path("version") version: String,
        @Body request: PushUpdateRequest = PushUpdateRequest(),
    ): PushUpdateResponse

    @GET("/api/v1/audit")
    suspend fun getAudit(@Query("limit") limit: Int = 100): AuditResponse

    @GET("/api/v1/offline-totp")
    suspend fun getOfflineTotp(): OfflineTotpResponse
}
