plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.google.devtools.ksp")
}

android {
    namespace = "com.phishguard"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.phishguard"
        minSdk = 24
        targetSdk = 34
        versionCode = 2
        versionName = "1.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // Backend base URL. Swap per-flavour or via -PthreatIntelUrl=… ; the app degrades to
        // on-device-only scoring when this host is unreachable, so a wrong value is not fatal.
        buildConfigField(
            "String",
            "THREAT_INTEL_BASE_URL",
            "\"${project.findProperty("threatIntelUrl") ?: "https://api.scambaiter.dev/"}\""
        )
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            isReturnDefaultValues = true
        }
    }

    packaging {
        resources.excludes += setOf("/META-INF/{AL2.0,LGPL2.1}")
    }
    sourceSets {
        getByName("test") {
            resources.srcDirs("src/main/assets")
        }
    }
}

// The unit tests load the same public_suffix_list.dat the app ships in assets/, so the §11 table
// runs against the real list rather than the built-in fallback.
//sourceSets {
//    getByName("test") {
//        resources.srcDir("src/main/assets")
//    }
//}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.cardview:cardview:1.0.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    // §3 — persisted browser choice, toggles, allow list
    implementation("androidx.datastore:datastore-preferences:1.1.1")

    // §8 — local blocklist, history log, report queue
    implementation("androidx.room:room-runtime:2.6.1")
    implementation("androidx.room:room-ktx:2.6.1")
    ksp("androidx.room:room-compiler:2.6.1")

    // §8 — periodic blocklist sync + batched report upload
    implementation("androidx.work:work-runtime-ktx:2.9.1")

    // §8 — threat-intel transport.
    // Gson comes in via converter-gson: Retrofit needs a JSON converter and this is the one with
    // no extra Gradle plugin. Swap for converter-kotlinx-serialization if you would rather not
    // ship Gson.
    implementation("com.squareup.retrofit2:retrofit:2.11.0")
    implementation("com.squareup.retrofit2:converter-gson:2.11.0")

    // QR scanning — unchanged, and still the only ML Kit dependency.
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.8.1")

    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core-ktx:1.6.1")
}
