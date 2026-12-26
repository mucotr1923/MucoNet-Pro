plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.mucahit.minapronet"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.mucahit.minapronet"
        // S9 (Android 10) hedefi. targetSdk 28: gomulu calistirilabilir dosyalarin
        // filesDir altindan calistirilabilmesi icin bilinerek dusuk tutuldu.
        minSdk = 26
        targetSdk = 28
        versionCode = 51
        versionName = "51.0"
        ndk { abiFilters += listOf("arm64-v8a") }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), getDefaultProguardFile("proguard-android-optimize.txt"))
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { checkReleaseBuilds = false }
}

dependencies {
    implementation(kotlin("stdlib"))
    implementation("androidx.appcompat:appcompat:1.7.0")
}
