plugins {
    id("com.android.application") version "8.13.2"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}

android {
    namespace = "dev.stade.core.androidsmoke"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.stade.core.androidsmoke"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"
        ndk.abiFilters += listOf("arm64-v8a", "x86_64")
    }

    sourceSets.named("main") {
        java.srcDir("../../target/generated/kotlin")
        jniLibs.srcDir("../../target/android-smoke/jniLibs")
    }

    packaging {
        jniLibs.useLegacyPackaging = false
        jniLibs.keepDebugSymbols += "**/libstade_core_ffi.so"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation("net.java.dev.jna:jna:5.18.1@aar")
}
