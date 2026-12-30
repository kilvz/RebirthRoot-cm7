plugins {
    id("com.android.application")
}

android {
    namespace = "com.rebirthroot"
    compileSdk = 36

    val releaseKeystoreFile = System.getenv("REBIRTH_KEYSTORE_FILE")
    val releaseKeystorePassword = System.getenv("REBIRTH_KEYSTORE_PASSWORD")
    val releaseKeyAlias = System.getenv("REBIRTH_KEY_ALIAS")
    val releaseKeyPassword = System.getenv("REBIRTH_KEY_PASSWORD")
    val hasReleaseSigning = !releaseKeystoreFile.isNullOrBlank()
            && !releaseKeystorePassword.isNullOrBlank()
            && !releaseKeyAlias.isNullOrBlank()
            && !releaseKeyPassword.isNullOrBlank()
    val isCiBuild = System.getenv("GITHUB_ACTIONS") == "true"
            || System.getenv("CI") == "true"

    defaultConfig {
        applicationId = "com.rebirthroot"
        minSdk = 30
        targetSdk = 36
        versionCode = 403
        versionName = "2.0.10"

        // CI overrides these from the release tag or workflow inputs; local builds
        // keep the defaults above. Release builds in CI must use the release
        // signing secrets (never the runner's ephemeral debug keystore).
        System.getenv("REBIRTH_VERSION_CODE")?.toIntOrNull()?.let { versionCode = it }
        System.getenv("REBIRTH_VERSION_NAME")?.takeIf { it.isNotBlank() }?.let { versionName = it }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                val keystore = file(releaseKeystoreFile!!)
                if (!keystore.isFile) {
                    throw org.gradle.api.GradleException(
                        "REBIRTH_KEYSTORE_FILE does not exist: ${keystore.absolutePath}")
                }
                storeFile = keystore
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            signingConfig = when {
                hasReleaseSigning -> signingConfigs.getByName("release")
                isCiBuild -> throw org.gradle.api.GradleException(
                    "CI release builds require REBIRTH_KEYSTORE_FILE, " +
                        "REBIRTH_KEYSTORE_PASSWORD, REBIRTH_KEY_ALIAS and REBIRTH_KEY_PASSWORD")
                else -> signingConfigs.getByName("debug")
            }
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
