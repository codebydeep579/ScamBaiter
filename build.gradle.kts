// Top-level build file.
//
// These plugin versions are the ones this tree was written against. If your Android Studio pins
// a different AGP/Kotlin pair, bump all three together (AGP, Kotlin, KSP — KSP's version must
// match Kotlin exactly, e.g. Kotlin 1.9.24 -> KSP 1.9.24-1.0.20). Nothing in the app source
// depends on a specific version.
plugins {
    id("com.android.application") version "8.5.2" apply false
    id("org.jetbrains.kotlin.android") version "1.9.24" apply false
    id("com.google.devtools.ksp") version "1.9.24-1.0.20" apply false
}
