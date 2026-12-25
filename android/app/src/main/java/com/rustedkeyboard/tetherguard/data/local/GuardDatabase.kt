package com.rustedkeyboard.tetherguard.data.local

import android.content.Context
import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Upsert
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.AlertEvent
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalItem
import com.rustedkeyboard.tetherguard.data.api.dto.AuditResponse
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.MachinesResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.SnapshotRecordDto
import com.rustedkeyboard.tetherguard.data.api.dto.UnassignedAccount
import com.rustedkeyboard.tetherguard.data.api.dto.UpdatesResponse
import kotlinx.serialization.encodeToString

/**
 * Cached live dashboard snapshot persisted in Room for instant cold-start loading and offline resilience.
 */
@Entity(tableName = "overview_cache")
data class OverviewCacheEntity(
    @PrimaryKey val id: Int = SINGLETON_ID,
    @ColumnInfo(name = "overview_json") val overviewJson: String,
    @ColumnInfo(name = "tamper_machine_ids_json") val tamperMachineIdsJson: String,
    @ColumnInfo(name = "install_mode_expiries_json") val installModeExpiriesJson: String,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
) {
    companion object {
        const val SINGLETON_ID = 1
    }
}

@Dao
interface OverviewCacheDao {
    @Query("SELECT * FROM overview_cache WHERE id = :id LIMIT 1")
    suspend fun load(id: Int = OverviewCacheEntity.SINGLETON_ID): OverviewCacheEntity?

    @Upsert
    suspend fun upsert(entity: OverviewCacheEntity)

    @Query("DELETE FROM overview_cache")
    suspend fun clear()
}

/**
 * Cached Approval Queue + unassigned account snapshot persisted in Room for instant cold-start loading.
 */
@Entity(tableName = "approvals_cache")
data class ApprovalsCacheEntity(
    @PrimaryKey val id: Int = SINGLETON_ID,
    @ColumnInfo(name = "approvals_json") val approvalsJson: String,
    @ColumnInfo(name = "unassigned_accounts_json") val unassignedAccountsJson: String,
    @ColumnInfo(name = "profiles_json") val profilesJson: String,
    @ColumnInfo(name = "machine_os_map_json") val machineOsMapJson: String,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
) {
    companion object {
        const val SINGLETON_ID = 1
    }
}

@Dao
interface ApprovalsCacheDao {
    @Query("SELECT * FROM approvals_cache WHERE id = :id LIMIT 1")
    suspend fun load(id: Int = ApprovalsCacheEntity.SINGLETON_ID): ApprovalsCacheEntity?

    @Upsert
    suspend fun upsert(entity: ApprovalsCacheEntity)

    @Query("DELETE FROM approvals_cache")
    suspend fun clear()
}

/**
 * Cached Safety Alerts & Snapshot *metadata* persisted in Room.
 *
 * Security invariant: decrypted snapshot JPEG bytes are NEVER stored in Room or on disk.
 */
@Entity(tableName = "alerts_cache")
data class AlertsCacheEntity(
    @PrimaryKey val id: Int = SINGLETON_ID,
    @ColumnInfo(name = "alerts_json") val alertsJson: String,
    @ColumnInfo(name = "snapshots_json") val snapshotsJson: String,
    @ColumnInfo(name = "profiles_json") val profilesJson: String,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
) {
    companion object {
        const val SINGLETON_ID = 1
    }
}

@Dao
interface AlertsCacheDao {
    @Query("SELECT * FROM alerts_cache WHERE id = :id LIMIT 1")
    suspend fun load(id: Int = AlertsCacheEntity.SINGLETON_ID): AlertsCacheEntity?

    @Upsert
    suspend fun upsert(entity: AlertsCacheEntity)

    @Query("DELETE FROM alerts_cache")
    suspend fun clear()
}

/**
 * Cached Policies, Multi-Parent Audit Log, Machines, and Ed25519 Signed Updates persisted in Room.
 */
@Entity(tableName = "policies_cache")
data class PoliciesCacheEntity(
    @PrimaryKey val id: Int = SINGLETON_ID,
    @ColumnInfo(name = "policy_json") val policyJson: String?,
    @ColumnInfo(name = "audit_json") val auditJson: String?,
    @ColumnInfo(name = "machines_json") val machinesJson: String?,
    @ColumnInfo(name = "updates_json") val updatesJson: String?,
    @ColumnInfo(name = "updated_at_ms") val updatedAtMs: Long,
) {
    companion object {
        const val SINGLETON_ID = 1
    }
}

@Dao
interface PoliciesCacheDao {
    @Query("SELECT * FROM policies_cache WHERE id = :id LIMIT 1")
    suspend fun load(id: Int = PoliciesCacheEntity.SINGLETON_ID): PoliciesCacheEntity?

    @Upsert
    suspend fun upsert(entity: PoliciesCacheEntity)

    @Query("DELETE FROM policies_cache")
    suspend fun clear()
}

@Database(
    entities = [
        OverviewCacheEntity::class,
        ApprovalsCacheEntity::class,
        AlertsCacheEntity::class,
        PoliciesCacheEntity::class,
    ],
    version = 4,
    exportSchema = false,
)
abstract class GuardDatabase : RoomDatabase() {
    abstract fun overviewCacheDao(): OverviewCacheDao
    abstract fun approvalsCacheDao(): ApprovalsCacheDao
    abstract fun alertsCacheDao(): AlertsCacheDao
    abstract fun policiesCacheDao(): PoliciesCacheDao

    companion object {
        private const val DB_NAME = "tetherguard_cache.db"

        fun create(context: Context): GuardDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                GuardDatabase::class.java,
                DB_NAME,
            )
                .fallbackToDestructiveMigration(dropAllTables = true)
                .build()
        }
    }
}

/**
 * Domain representation of the cached Overview snapshot stored in Room.
 */
data class CachedOverviewSnapshot(
    val overview: OverviewResponse,
    val tamperMachineIds: Set<String> = emptySet(),
    val installModeExpiriesEpoch: Map<String, Long> = emptyMap(),
    val updatedAtMs: Long = 0L,
)

/**
 * Persistence abstraction over Room [OverviewCacheDao] enabling deterministic JVM unit testing.
 */
interface OverviewCacheStore {
    suspend fun load(): CachedOverviewSnapshot?
    suspend fun save(snapshot: CachedOverviewSnapshot)
    suspend fun clear()
}

class RoomOverviewCacheStore(
    private val dao: OverviewCacheDao,
) : OverviewCacheStore {
    override suspend fun load(): CachedOverviewSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val overview = GuardJson.decodeFromString<OverviewResponse>(entity.overviewJson)
            val tamperIds = GuardJson.decodeFromString<Set<String>>(entity.tamperMachineIdsJson)
            val installExpiries = GuardJson.decodeFromString<Map<String, Long>>(entity.installModeExpiriesJson)
            CachedOverviewSnapshot(
                overview = overview,
                tamperMachineIds = tamperIds,
                installModeExpiriesEpoch = installExpiries,
                updatedAtMs = entity.updatedAtMs,
            )
        }.getOrNull()
    }

    override suspend fun save(snapshot: CachedOverviewSnapshot) {
        val entity = OverviewCacheEntity(
            id = OverviewCacheEntity.SINGLETON_ID,
            overviewJson = GuardJson.encodeToString(snapshot.overview),
            tamperMachineIdsJson = GuardJson.encodeToString(snapshot.tamperMachineIds),
            installModeExpiriesJson = GuardJson.encodeToString(snapshot.installModeExpiriesEpoch),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }
}

class InMemoryOverviewCacheStore(
    initial: CachedOverviewSnapshot? = null,
) : OverviewCacheStore {
    @Volatile
    private var cached: CachedOverviewSnapshot? = initial

    override suspend fun load(): CachedOverviewSnapshot? = cached

    override suspend fun save(snapshot: CachedOverviewSnapshot) {
        cached = snapshot
    }

    override suspend fun clear() {
        cached = null
    }
}

/**
 * Domain representation of the cached Approval Queue and unassigned OS accounts stored in Room.
 */
data class CachedApprovalsSnapshot(
    val approvals: List<ApprovalItem> = emptyList(),
    val unassignedAccounts: List<UnassignedAccount> = emptyList(),
    val profiles: List<KidProfile> = emptyList(),
    val machineOsMap: Map<String, OsFamily> = emptyMap(),
    val updatedAtMs: Long = 0L,
)

interface ApprovalsCacheStore {
    suspend fun load(): CachedApprovalsSnapshot?
    suspend fun save(snapshot: CachedApprovalsSnapshot)
    suspend fun clear()
}

class RoomApprovalsCacheStore(
    private val dao: ApprovalsCacheDao,
) : ApprovalsCacheStore {
    override suspend fun load(): CachedApprovalsSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val approvals = GuardJson.decodeFromString<List<ApprovalItem>>(entity.approvalsJson)
            val accounts = GuardJson.decodeFromString<List<UnassignedAccount>>(entity.unassignedAccountsJson)
            val profiles = GuardJson.decodeFromString<List<KidProfile>>(entity.profilesJson)
            val machineOs = GuardJson.decodeFromString<Map<String, OsFamily>>(entity.machineOsMapJson)
            CachedApprovalsSnapshot(
                approvals = approvals,
                unassignedAccounts = accounts,
                profiles = profiles,
                machineOsMap = machineOs,
                updatedAtMs = entity.updatedAtMs,
            )
        }.getOrNull()
    }

    override suspend fun save(snapshot: CachedApprovalsSnapshot) {
        val entity = ApprovalsCacheEntity(
            id = ApprovalsCacheEntity.SINGLETON_ID,
            approvalsJson = GuardJson.encodeToString(snapshot.approvals),
            unassignedAccountsJson = GuardJson.encodeToString(snapshot.unassignedAccounts),
            profilesJson = GuardJson.encodeToString(snapshot.profiles),
            machineOsMapJson = GuardJson.encodeToString(snapshot.machineOsMap),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }
}

class InMemoryApprovalsCacheStore(
    initial: CachedApprovalsSnapshot? = null,
) : ApprovalsCacheStore {
    @Volatile
    private var cached: CachedApprovalsSnapshot? = initial

    override suspend fun load(): CachedApprovalsSnapshot? = cached

    override suspend fun save(snapshot: CachedApprovalsSnapshot) {
        cached = snapshot
    }

    override suspend fun clear() {
        cached = null
    }
}

/**
 * Metadata-only snapshot of Safety Alerts & triggered snapshots cached in Room.
 */
data class CachedAlertsSnapshot(
    val alerts: List<AlertEvent> = emptyList(),
    val snapshots: List<SnapshotRecordDto> = emptyList(),
    val profiles: List<KidProfile> = emptyList(),
    val updatedAtMs: Long = 0L,
)

interface AlertsCacheStore {
    suspend fun load(): CachedAlertsSnapshot?
    suspend fun save(snapshot: CachedAlertsSnapshot)
    suspend fun clear()
}

class RoomAlertsCacheStore(
    private val dao: AlertsCacheDao,
) : AlertsCacheStore {
    override suspend fun load(): CachedAlertsSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val alerts = GuardJson.decodeFromString<List<AlertEvent>>(entity.alertsJson)
            val snapshots = GuardJson.decodeFromString<List<SnapshotRecordDto>>(entity.snapshotsJson)
            val profiles = GuardJson.decodeFromString<List<KidProfile>>(entity.profilesJson)
            CachedAlertsSnapshot(
                alerts = alerts,
                snapshots = snapshots,
                profiles = profiles,
                updatedAtMs = entity.updatedAtMs,
            )
        }.getOrNull()
    }

    override suspend fun save(snapshot: CachedAlertsSnapshot) {
        val entity = AlertsCacheEntity(
            id = AlertsCacheEntity.SINGLETON_ID,
            alertsJson = GuardJson.encodeToString(snapshot.alerts),
            snapshotsJson = GuardJson.encodeToString(snapshot.snapshots),
            profilesJson = GuardJson.encodeToString(snapshot.profiles),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }
}

class InMemoryAlertsCacheStore(
    initial: CachedAlertsSnapshot? = null,
) : AlertsCacheStore {
    @Volatile
    private var cached: CachedAlertsSnapshot? = initial

    override suspend fun load(): CachedAlertsSnapshot? = cached

    override suspend fun save(snapshot: CachedAlertsSnapshot) {
        cached = snapshot
    }

    override suspend fun clear() {
        cached = null
    }
}

/**
 * Domain representation of the cached Policies, Audit Log, Machines, and Updates snapshot.
 */
data class CachedPoliciesSnapshot(
    val policyResponse: PolicyResponse? = null,
    val auditResponse: AuditResponse? = null,
    val machinesResponse: MachinesResponse? = null,
    val updatesResponse: UpdatesResponse? = null,
    val updatedAtMs: Long = 0L,
)

interface PoliciesCacheStore {
    suspend fun load(): CachedPoliciesSnapshot?
    suspend fun save(snapshot: CachedPoliciesSnapshot)
    suspend fun clear()
}

class RoomPoliciesCacheStore(
    private val dao: PoliciesCacheDao,
) : PoliciesCacheStore {
    override suspend fun load(): CachedPoliciesSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val policy = entity.policyJson?.let { GuardJson.decodeFromString<PolicyResponse>(it) }
            val audit = entity.auditJson?.let { GuardJson.decodeFromString<AuditResponse>(it) }
            val machines = entity.machinesJson?.let { GuardJson.decodeFromString<MachinesResponse>(it) }
            val updates = entity.updatesJson?.let { GuardJson.decodeFromString<UpdatesResponse>(it) }
            CachedPoliciesSnapshot(
                policyResponse = policy,
                auditResponse = audit,
                machinesResponse = machines,
                updatesResponse = updates,
                updatedAtMs = entity.updatedAtMs,
            )
        }.getOrNull()
    }

    override suspend fun save(snapshot: CachedPoliciesSnapshot) {
        val entity = PoliciesCacheEntity(
            id = PoliciesCacheEntity.SINGLETON_ID,
            policyJson = snapshot.policyResponse?.let { GuardJson.encodeToString(it) },
            auditJson = snapshot.auditResponse?.let { GuardJson.encodeToString(it) },
            machinesJson = snapshot.machinesResponse?.let { GuardJson.encodeToString(it) },
            updatesJson = snapshot.updatesResponse?.let { GuardJson.encodeToString(it) },
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }
}

class InMemoryPoliciesCacheStore(
    initial: CachedPoliciesSnapshot? = null,
) : PoliciesCacheStore {
    @Volatile
    private var cached: CachedPoliciesSnapshot? = initial

    override suspend fun load(): CachedPoliciesSnapshot? = cached

    override suspend fun save(snapshot: CachedPoliciesSnapshot) {
        cached = snapshot
    }

    override suspend fun clear() {
        cached = null
    }
}
