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
    version = 5,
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
    private val payloadCipher: RoomPayloadCipher,
) : OverviewCacheStore {
    override suspend fun load(): CachedOverviewSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val overview = GuardJson.decodeFromString<OverviewResponse>(
                payloadCipher.decrypt(DOMAIN_OVERVIEW, entity.overviewJson),
            )
            val tamperIds = GuardJson.decodeFromString<Set<String>>(
                payloadCipher.decrypt(DOMAIN_TAMPER, entity.tamperMachineIdsJson),
            )
            val installExpiries = GuardJson.decodeFromString<Map<String, Long>>(
                payloadCipher.decrypt(DOMAIN_INSTALL, entity.installModeExpiriesJson),
            )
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
            overviewJson = payloadCipher.encrypt(DOMAIN_OVERVIEW, GuardJson.encodeToString(snapshot.overview)),
            tamperMachineIdsJson = payloadCipher.encrypt(DOMAIN_TAMPER, GuardJson.encodeToString(snapshot.tamperMachineIds)),
            installModeExpiriesJson = payloadCipher.encrypt(DOMAIN_INSTALL, GuardJson.encodeToString(snapshot.installModeExpiriesEpoch)),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }

    private companion object {
        const val DOMAIN_OVERVIEW = "overview:overview"
        const val DOMAIN_TAMPER = "overview:tamper"
        const val DOMAIN_INSTALL = "overview:install"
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
    private val payloadCipher: RoomPayloadCipher,
) : ApprovalsCacheStore {
    override suspend fun load(): CachedApprovalsSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val approvals = GuardJson.decodeFromString<List<ApprovalItem>>(
                payloadCipher.decrypt(DOMAIN_APPROVALS, entity.approvalsJson),
            )
            val accounts = GuardJson.decodeFromString<List<UnassignedAccount>>(
                payloadCipher.decrypt(DOMAIN_UNASSIGNED, entity.unassignedAccountsJson),
            )
            val profiles = GuardJson.decodeFromString<List<KidProfile>>(
                payloadCipher.decrypt(DOMAIN_PROFILES, entity.profilesJson),
            )
            val machineOs = GuardJson.decodeFromString<Map<String, OsFamily>>(
                payloadCipher.decrypt(DOMAIN_MACHINE_OS, entity.machineOsMapJson),
            )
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
            approvalsJson = payloadCipher.encrypt(DOMAIN_APPROVALS, GuardJson.encodeToString(snapshot.approvals)),
            unassignedAccountsJson = payloadCipher.encrypt(DOMAIN_UNASSIGNED, GuardJson.encodeToString(snapshot.unassignedAccounts)),
            profilesJson = payloadCipher.encrypt(DOMAIN_PROFILES, GuardJson.encodeToString(snapshot.profiles)),
            machineOsMapJson = payloadCipher.encrypt(DOMAIN_MACHINE_OS, GuardJson.encodeToString(snapshot.machineOsMap)),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }

    private companion object {
        const val DOMAIN_APPROVALS = "approvals:approvals"
        const val DOMAIN_UNASSIGNED = "approvals:unassigned"
        const val DOMAIN_PROFILES = "approvals:profiles"
        const val DOMAIN_MACHINE_OS = "approvals:machine_os"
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
    private val payloadCipher: RoomPayloadCipher,
) : AlertsCacheStore {
    override suspend fun load(): CachedAlertsSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val alerts = GuardJson.decodeFromString<List<AlertEvent>>(
                payloadCipher.decrypt(DOMAIN_ALERTS, entity.alertsJson),
            )
            val snapshots = GuardJson.decodeFromString<List<SnapshotRecordDto>>(
                payloadCipher.decrypt(DOMAIN_SNAPSHOTS, entity.snapshotsJson),
            )
            val profiles = GuardJson.decodeFromString<List<KidProfile>>(
                payloadCipher.decrypt(DOMAIN_PROFILES, entity.profilesJson),
            )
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
            alertsJson = payloadCipher.encrypt(DOMAIN_ALERTS, GuardJson.encodeToString(snapshot.alerts)),
            snapshotsJson = payloadCipher.encrypt(DOMAIN_SNAPSHOTS, GuardJson.encodeToString(snapshot.snapshots)),
            profilesJson = payloadCipher.encrypt(DOMAIN_PROFILES, GuardJson.encodeToString(snapshot.profiles)),
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }

    private companion object {
        const val DOMAIN_ALERTS = "alerts:alerts"
        const val DOMAIN_SNAPSHOTS = "alerts:snapshots"
        const val DOMAIN_PROFILES = "alerts:profiles"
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
    private val payloadCipher: RoomPayloadCipher,
) : PoliciesCacheStore {
    override suspend fun load(): CachedPoliciesSnapshot? {
        val entity = dao.load() ?: return null
        return runCatching {
            val policy = entity.policyJson?.let {
                GuardJson.decodeFromString<PolicyResponse>(payloadCipher.decrypt(DOMAIN_POLICY, it))
            }
            val audit = entity.auditJson?.let {
                GuardJson.decodeFromString<AuditResponse>(payloadCipher.decrypt(DOMAIN_AUDIT, it))
            }
            val machines = entity.machinesJson?.let {
                GuardJson.decodeFromString<MachinesResponse>(payloadCipher.decrypt(DOMAIN_MACHINES, it))
            }
            val updates = entity.updatesJson?.let {
                GuardJson.decodeFromString<UpdatesResponse>(payloadCipher.decrypt(DOMAIN_UPDATES, it))
            }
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
            policyJson = snapshot.policyResponse?.let {
                payloadCipher.encrypt(DOMAIN_POLICY, GuardJson.encodeToString(it))
            },
            auditJson = snapshot.auditResponse?.let {
                payloadCipher.encrypt(DOMAIN_AUDIT, GuardJson.encodeToString(it))
            },
            machinesJson = snapshot.machinesResponse?.let {
                payloadCipher.encrypt(DOMAIN_MACHINES, GuardJson.encodeToString(it))
            },
            updatesJson = snapshot.updatesResponse?.let {
                payloadCipher.encrypt(DOMAIN_UPDATES, GuardJson.encodeToString(it))
            },
            updatedAtMs = snapshot.updatedAtMs,
        )
        dao.upsert(entity)
    }

    override suspend fun clear() {
        dao.clear()
    }

    private companion object {
        const val DOMAIN_POLICY = "policies:policy"
        const val DOMAIN_AUDIT = "policies:audit"
        const val DOMAIN_MACHINES = "policies:machines"
        const val DOMAIN_UPDATES = "policies:updates"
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
