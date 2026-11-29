# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# ============================================================================
# Preserve stack traces and line numbers for crash reporting
# ============================================================================
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# ============================================================================
# Kotlin metadata for reflection
# ============================================================================
-keepattributes *Annotation*
-keepattributes Signature
-keepattributes InnerClasses
-keepattributes EnclosingMethod

# ============================================================================
# Go Mobile bindings - keep entire mobile package
# ============================================================================
-keep class mobile.** { *; }
-keepclassmembers class mobile.** { *; }
-dontwarn mobile.**

# ============================================================================
# Native methods (JNI) - required for Go Mobile bindings
# ============================================================================
-keepclasseswithmembernames class * {
    native <methods>;
}

# ============================================================================
# Kotlin Parcelize - keep Parcelable classes and their CREATOR fields
# ============================================================================
-keep class io.github.picocrypt_ng.picocrypt_ng.FormData { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.KeyfileInfo { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.DecryptionInfo { *; }

# Keep Parcelable implementation
-keep class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}

# Keep Parcelize generated code
-keepclassmembers class * implements android.os.Parcelable {
    static ** CREATOR;
}

# ============================================================================
# ViewModels - keep for SavedStateHandle and lifecycle
# ============================================================================
-keep class io.github.picocrypt_ng.picocrypt_ng.MainViewModel { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.OperationViewModel { *; }
-keep class * extends androidx.lifecycle.ViewModel {
    <init>(...);
}

# Keep ViewModel constructors
-keepclassmembers class * extends androidx.lifecycle.ViewModel {
    <init>(...);
}

# ============================================================================
# JSON classes (org.json) - used in GoBridge
# ============================================================================
-keep class org.json.** { *; }
-keepclassmembers class org.json.** { *; }

# ============================================================================
# Coroutines - keep coroutine-related classes
# ============================================================================
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}

# Keep the continuation parameter type stable across R8 builds.
-keepclassmembers,allowshrinking,allowobfuscation class kotlinx.coroutines.flow.FlowKt__LimitKt {
    private static java.lang.Object emitAbort$FlowKt__LimitKt(kotlinx.coroutines.flow.FlowCollector,java.lang.Object,java.lang.Object,kotlin.coroutines.Continuation);
}
-keepclassmembers class kotlinx.coroutines.** {
    volatile <fields>;
}

# ============================================================================
# Compose - additional rules if needed (default rules should cover most)
# ============================================================================
# Compose BOM typically includes ProGuard rules, but keep these for safety
-keep class androidx.compose.** { *; }
-keepclassmembers class androidx.compose.** { *; }

# ============================================================================
# Keep application classes
# ============================================================================
-keep class io.github.picocrypt_ng.picocrypt_ng.MainActivity { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.GoBridge { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.OperationManager { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.FileCopyService { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.OperationForegroundService { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.AppError { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.OperationState { *; }

# ============================================================================
# Keep data classes used in StateFlow and other reactive components
# ============================================================================
-keep class io.github.picocrypt_ng.picocrypt_ng.EncryptOptions { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.DecryptOptions { *; }
-keep class io.github.picocrypt_ng.picocrypt_ng.ProgressState { *; }