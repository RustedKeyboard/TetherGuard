# TetherGuard Android ProGuard / R8 release rules (Phase A8)

# Preserve annotations, generics, inner classes, and reflection metadata required by
# Kotlinx Serialization, Retrofit, Room, WorkManager, and Jetpack Glance.
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod, Exceptions

# ---------------------------------------------------------------------------
# Kotlinx Serialization DTOs, sealed hierarchies & custom serializers
# ---------------------------------------------------------------------------
-dontnote kotlinx.serialization.AnnotationsKt

-keep,includedescriptorclasses class com.rustedkeyboard.tetherguard.data.api.dto.** { *; }
-keep,includedescriptorclasses class com.rustedkeyboard.tetherguard.data.local.StoredCredentials { *; }
-keep,includedescriptorclasses class com.rustedkeyboard.tetherguard.data.local.StoredCredentials$* { *; }

-keep @kotlinx.serialization.Serializable class com.rustedkeyboard.tetherguard.** { *; }
-keepclassmembers @kotlinx.serialization.Serializable class com.rustedkeyboard.tetherguard.** {
    static ** Companion;
    static kotlinx.serialization.KSerializer serializer(...);
}
-keepclassmembers class com.rustedkeyboard.tetherguard.**$Companion {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclassmembers class com.rustedkeyboard.tetherguard.**$$serializer {
    *;
}
-keepclassmembers enum com.rustedkeyboard.tetherguard.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keep class com.rustedkeyboard.tetherguard.data.api.dto.OsFamilySerializer { *; }
-keep class * implements kotlinx.serialization.KSerializer {
    public static final ** INSTANCE;
    public <init>();
}
-keep class com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent { *; }
-keep class com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent$* { *; }
-keep class com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest { *; }
-keep class com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest$* { *; }

# ---------------------------------------------------------------------------
# Retrofit API Contract
# ---------------------------------------------------------------------------
-keep interface com.rustedkeyboard.tetherguard.data.api.GuardApiService { *; }
-keepattributes RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations

# ---------------------------------------------------------------------------
# UnifiedPush & Android Manifest Components
# ---------------------------------------------------------------------------
-keep class com.rustedkeyboard.tetherguard.TetherGuardApp { *; }
-keep class com.rustedkeyboard.tetherguard.MainActivity { *; }
-keep class com.rustedkeyboard.tetherguard.push.UnifiedPushReceiver { *; }
-keep class com.rustedkeyboard.tetherguard.push.NotificationActionReceiver { *; }
-keep class com.rustedkeyboard.tetherguard.push.NotificationActionConfirmActivity { *; }
-keep class com.rustedkeyboard.tetherguard.push.PersistentWebSocketService { *; }
-keep class com.rustedkeyboard.tetherguard.widget.TetherGuardWidgetReceiver { *; }
-keep class com.rustedkeyboard.tetherguard.widget.TetherGuardWidget { *; }
-keep class com.rustedkeyboard.tetherguard.widget.WidgetActionConfirmActivity { *; }
-keep class com.rustedkeyboard.tetherguard.widget.KidWidgetConfigActivity { *; }

# ---------------------------------------------------------------------------
# WorkManager CoroutineWorker Reflection Constructors
# ---------------------------------------------------------------------------
-keep class com.rustedkeyboard.tetherguard.push.NotificationActionWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class com.rustedkeyboard.tetherguard.widget.WidgetActionWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class com.rustedkeyboard.tetherguard.widget.WidgetRefreshWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep public class * extends androidx.work.ListenableWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# ---------------------------------------------------------------------------
# Jetpack Glance ActionCallback Reflection Entry Points
# ---------------------------------------------------------------------------
-keep public class * implements androidx.glance.appwidget.action.ActionCallback {
    public <init>();
}
-keep class com.rustedkeyboard.tetherguard.widget.WidgetRefreshCallback {
    public <init>();
}
-keep class com.rustedkeyboard.tetherguard.widget.WidgetQuickActionCallback {
    public <init>();
}

# ---------------------------------------------------------------------------
# Room Database Generated Implementations
# ---------------------------------------------------------------------------
-keep class com.rustedkeyboard.tetherguard.data.local.GuardDatabase { *; }
-keep class com.rustedkeyboard.tetherguard.data.local.GuardDatabase_Impl { *; }
-keep class * extends androidx.room.RoomDatabase {
    public <init>();
}

# ---------------------------------------------------------------------------
# Defense-in-depth: Strip verbose/debug/info logging calls in release builds
# ---------------------------------------------------------------------------
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
