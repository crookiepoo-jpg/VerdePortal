plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
val appVer: String = rootProject.file("version.txt").takeIf { it.exists() }?.readText()?.trim() ?: "1.0"
android {
    namespace = "com.crookiepoo.verdecam"; compileSdk = 35
    defaultConfig { applicationId = "com.crookiepoo.verdecam"; minSdk = 26; targetSdk = 35
        versionCode = (System.getenv("GITHUB_RUN_NUMBER") ?: "100").toInt(); versionName = appVer }
    signingConfigs { getByName("debug") { storeFile = rootProject.file("debug.keystore"); storePassword = "android"; keyAlias = "androiddebugkey"; keyPassword = "android" } }
    buildTypes { release { isMinifyEnabled = false; signingConfig = signingConfigs.getByName("debug") } }
    lint { abortOnError = false; checkReleaseBuilds = false }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies { implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1") }
