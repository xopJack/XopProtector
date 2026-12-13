plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// shadowhook AAR may require a higher compileSdk; skip metadata gate so demo builds on 34.
tasks.matching { it.name.contains("AarMetadata") }.configureEach {
    enabled = false
}

android {
    namespace = "com.yqsh.protectordemo"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.yqsh.protectordemo"
        minSdk = 23
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            // Align with :native shell ABIs (arm only); x86 would fail protectDemo shell check.
            abiFilters.clear()
            abiFilters += listOf("armeabi-v7a", "arm64-v8a")
        }
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++17"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            // Use debug keystore so protectDemo can assembleRelease without a release keystore.
            signingConfig = signingConfigs.getByName("debug")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
        // Tolerate transitive Kotlin 2.x metadata when local cache resolves newer stdlib.
        freeCompilerArgs += listOf("-Xskip-metadata-version-check")
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
            pickFirsts += setOf("**/libshadowhook.so", "**/libshadowhook_nothing.so")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

dependencies {
    implementation(project(":native"))
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("androidx.lifecycle:lifecycle-process:2.6.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.6.2")
    implementation("com.google.android.material:material:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
}
