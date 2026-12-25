import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("rust")
}

val tauriProperties = Properties().apply {
    val propFile = file("tauri.properties")
    if (propFile.exists()) {
        propFile.inputStream().use { load(it) }
    }
}

// ── Release-подпись APK (Фаза 0/3, 24-25.12.2026) ──
// Единый приватный release keystore для King Orch Android и ProxyHydra/Hydra
// Android лежит ВНЕ git. Креды берутся из env (приоритет) или из
// signing.properties, путь к которому передаёт scripts/android-build.cjs
// (HYDRA_SIGNING_PROPERTIES); локальный app/signing.properties тоже
// подхватывается (он gitignored). Release-сборка без креды падает fail-closed:
// неподписанный/дебажный APK не должен уехать в релиз (signature-AIDL
// требует один и тот же release-сертификат у Hydra и King Orch).
val signingPropsFile: File? = sequenceOf(
    System.getenv("HYDRA_SIGNING_PROPERTIES")?.takeIf { it.isNotBlank() }?.let { file(it) },
    file("signing.properties"),
).filterNotNull().firstOrNull { it.isFile }
val signingProps = Properties().apply {
    signingPropsFile?.inputStream()?.use { load(it) }
}
val releaseKeyStoreFile: File? = (
    System.getenv("HYDRA_KEYSTORE")?.takeIf { it.isNotBlank() }
        ?: signingProps.getProperty("keystore")?.takeIf { it.isNotBlank() }
    )?.let { raw ->
    val f = File(raw)
    if (f.isAbsolute) f else File(signingPropsFile?.parentFile ?: projectDir, raw)
}
val releaseStorePassword = System.getenv("HYDRA_KEYSTORE_PASSWORD")?.takeIf { it.isNotBlank() }
    ?: signingProps.getProperty("storepass")?.takeIf { it.isNotBlank() }
val releaseKeyAlias = System.getenv("HYDRA_KEY_ALIAS")?.takeIf { it.isNotBlank() }
    ?: signingProps.getProperty("alias")?.takeIf { it.isNotBlank() }
val releaseKeyPassword = System.getenv("HYDRA_KEY_PASSWORD")?.takeIf { it.isNotBlank() }
    ?: signingProps.getProperty("keypass")?.takeIf { it.isNotBlank() }
val releaseSigningReady = releaseKeyStoreFile?.isFile == true &&
    releaseStorePassword != null && releaseKeyAlias != null && releaseKeyPassword != null
val releaseTaskRequested = gradle.startParameter.taskNames.any {
    it.contains("release", ignoreCase = true) || it == "build" || it.endsWith(":build")
}
if (releaseTaskRequested && !releaseSigningReady) {
    throw GradleException(
        "Release-подпись APK не настроена: задайте HYDRA_SIGNING_PROPERTIES " +
            "(signing.properties с keystore/storepass/alias/keypass) либо env " +
            "HYDRA_KEYSTORE/HYDRA_KEYSTORE_PASSWORD/HYDRA_KEY_ALIAS/HYDRA_KEY_PASSWORD. " +
            "Неподписанный release APK не собирается."
    )
}

android {
    compileSdk = 36
    namespace = "org.hydrachannels.app"
    defaultConfig {
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        applicationId = "org.hydrachannels.app"
        // minSdk 29 (Android 10+): требование плана (ConnectivityManager
        // .getConnectionOwnerUid() для UID-фильтра VPN-модуля plugin-proxy-channels,
        // W^X для .so из jniLibs).
        minSdk = 29
        targetSdk = 36
        versionCode = tauriProperties.getProperty("tauri.android.versionCode", "1").toInt()
        versionName = tauriProperties.getProperty("tauri.android.versionName", "1.0")
    }
    // .so из jniLibs (в т.ч. libproxy_jni.so/libmihomo.so плагина) обязаны
    // извлекаться в nativeLibraryDir — W^X (API 29+) разрешает загрузку оттуда.
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
    signingConfigs {
        if (releaseSigningReady) {
            create("release") {
                storeFile = releaseKeyStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }
    buildTypes {
        getByName("debug") {
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            isDebuggable = true
            isJniDebuggable = true
            isMinifyEnabled = false
            packaging {
                jniLibs.keepDebugSymbols.add("*/arm64-v8a/*.so")
                jniLibs.keepDebugSymbols.add("*/armeabi-v7a/*.so")
                jniLibs.keepDebugSymbols.add("*/x86/*.so")
                jniLibs.keepDebugSymbols.add("*/x86_64/*.so")
            }
        }
        getByName("release") {
            if (releaseSigningReady) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = true
            proguardFiles(
                *fileTree(".") { include("**/*.pro") }
                    .plus(getDefaultProguardFile("proguard-android-optimize.txt"))
                    .toList().toTypedArray()
            )
        }
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
    buildFeatures {
        buildConfig = true
    }
}

rust {
    rootDirRel = "../../../"
}

dependencies {
    implementation("androidx.webkit:webkit:1.14.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("com.google.android.material:material:1.12.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.4")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.0")
}

apply(from = "tauri.build.gradle.kts")
