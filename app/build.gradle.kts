plugins {
    id("com.android.application")
}

android {
    namespace = "com.rebirthroot"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.rebirthroot"
        minSdk = 30
        targetSdk = 36
        versionCode = 403
        versionName = "2.0.10"

        // CI overrides these from the release tag or workflow inputs; local builds
        // keep the defaults above so the ZIP is signed with the debug key.
        System.getenv("REBIRTH_VERSION_CODE")?.toIntOrNull()?.let { versionCode = it }
        System.getenv("REBIRTH_VERSION_NAME")?.takeIf { it.isNotBlank() }?.let { versionName = it }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            signingConfig = signingConfigs.getByName("debug")
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
        aidl = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("com.google.android.material:material:1.13.0")
    implementation("androidx.constraintlayout:constraintlayout:2.2.1")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}
