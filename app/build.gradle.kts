plugins {
    alias(libs.plugins.android.application)
}

val releaseSigning = mapOf(
    "storeFile" to System.getenv("REBIRTH_RELEASE_KEYSTORE"),
    "storePassword" to System.getenv("REBIRTH_RELEASE_STORE_PASSWORD"),
    "keyAlias" to System.getenv("REBIRTH_RELEASE_KEY_ALIAS"),
    "keyPassword" to System.getenv("REBIRTH_RELEASE_KEY_PASSWORD")
)

android {
    namespace = "com.rebirthroot"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.rebirthroot"
        minSdk = 30
        targetSdk = 36
        versionCode = 383
        versionName = "v1.4.29-fix1-beta.1-cm7"

        // Local debug defaults only; releases require explicit, reviewed version inputs.
        System.getenv("REBIRTH_VERSION_CODE")?.toIntOrNull()?.let { versionCode = it }
        System.getenv("REBIRTH_VERSION_NAME")?.takeIf { it.isNotBlank() }?.let { versionName = it }
    }

    signingConfigs {
        if (releaseSigning.values.all { !it.isNullOrBlank() }) {
            create("release") {
                storeFile = file(requireNotNull(releaseSigning["storeFile"]))
                storePassword = releaseSigning["storePassword"]
                keyAlias = releaseSigning["keyAlias"]
                keyPassword = releaseSigning["keyPassword"]
            }
        }
    }

    buildTypes {
        debug {
            signingConfig = signingConfigs.getByName("debug")
        }
        release {
            signingConfig = signingConfigs.findByName("release")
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
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.androidx.constraintlayout)
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}

// Never apply the debug key to a release. The gate also requires independently
// reviewed artifact digests and explicit version metadata.
val validateReleaseInputs by tasks.registering(Exec::class) {
    workingDir(rootProject.projectDir)
    commandLine("python3", "-m", "tools.check_release")
}

tasks.matching { it.name == "preReleaseBuild" }.configureEach {
    dependsOn(validateReleaseInputs)
}
