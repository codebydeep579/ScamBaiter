# Retrofit / Gson: the DTOs are reflected over, so their field names must survive shrinking.
-keepclassmembers,allowobfuscation class com.phishguard.ReportDto { *; }
-keepclassmembers,allowobfuscation class com.phishguard.ReportBatchDto { *; }
-keepclassmembers,allowobfuscation class com.phishguard.BlocklistEntryDto { *; }
-keepclassmembers,allowobfuscation class com.phishguard.BlocklistResponseDto { *; }
-keepattributes Signature, InnerClasses, EnclosingMethod, RuntimeVisibleAnnotations

-keep,allowobfuscation,allowshrinking interface retrofit2.Call
-keep,allowobfuscation,allowshrinking class retrofit2.Response
-keep,allowobfuscation,allowshrinking class kotlin.coroutines.Continuation
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn retrofit2.**

# WorkManager instantiates workers by name.
-keep class com.phishguard.ReportUploadWorker { <init>(...); }
-keep class com.phishguard.BlocklistSyncWorker { <init>(...); }

# Room generates implementations against these.
-keep class * extends androidx.room.RoomDatabase { <init>(); }

# The engine's reason codes are compared as strings in tests and reports.
-keepclassmembers class com.phishguard.PhishingEngine { public static final java.lang.String R_*; }
